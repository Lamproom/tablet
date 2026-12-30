//! Captive-portal HTTP 204 probe and on-demand public egress IP lookup.
//! Plain HTTP requests use `std::net::TcpStream` directly with no redirects.
//! Redirect URLs are returned privately to the daemon and never logged.

use anyhow::{Result, anyhow};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
use tablet_core::network::{PortalCheckResult, PortalState, parse_http_portal};

fn split_http_url(url: &str) -> Result<(String, u16, String)> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| anyhow!("portal check requires an http:// URL"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".into()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| anyhow!("invalid port `{p}`"))?,
        ),
        _ => (authority.trim_matches(['[', ']']).to_string(), 80),
    };
    if host.is_empty() {
        return Err(anyhow!("URL has no host"));
    }
    Ok((host, port, path))
}

fn http_get(url: &str, timeout: Duration, headers_only: bool) -> Result<String> {
    let deadline = Instant::now() + timeout;
    let (host, port, path) = split_http_url(url)?;
    let rem = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow!("portal check timed out"))?;
    let (tx, rx) = std::sync::mpsc::channel();
    let host_c = host.clone();
    std::thread::spawn(move || {
        let addrs: Vec<SocketAddr> = (host_c.as_str(), port)
            .to_socket_addrs()
            .map(|it| it.collect())
            .unwrap_or_default();
        let _ = tx.send(addrs);
    });
    let mut addrs = rx
        .recv_timeout(rem)
        .map_err(|_| anyhow!("could not resolve {host} in time"))?;
    if addrs.is_empty() {
        return Err(anyhow!("could not resolve {host}"));
    }
    // Prefer IPv4 first, then IPv6, trying up to 4 addresses inside the deadline.
    addrs.sort_by_key(|a| a.is_ipv6());
    let mut stream = None;
    for addr in addrs.into_iter().take(4) {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if let Ok(s) = TcpStream::connect_timeout(&addr, left.min(Duration::from_secs(2))) {
            stream = Some(s);
            break;
        }
    }
    let Some(mut stream) = stream else {
        return Err(anyhow!("could not connect to {host}"));
    };
    let left = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| anyhow!("portal check timed out"))?;
    stream.set_write_timeout(Some(left))?;
    let mut at = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    if port != 80 {
        at = format!("{at}:{port}");
    }
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {at}\r\nUser-Agent: tablet\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    const MAX_BYTES: usize = 16 * 1024;
    while buf.len() < MAX_BYTES {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_BYTES - buf.len());
                buf.extend_from_slice(&tmp[..take]);
                if headers_only && buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if (e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut)
                    && !buf.is_empty() =>
            {
                break;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Checks `portal_url` (plain HTTP 204 endpoint) without following redirects.
pub fn check_portal(portal_url: &str, timeout: Duration) -> (PortalCheckResult, Option<u64>) {
    if portal_url.trim().is_empty() {
        return (
            PortalCheckResult {
                state: PortalState::Clear,
                url: None,
            },
            None,
        );
    }
    let start = Instant::now();
    match http_get(portal_url, timeout, true) {
        Ok(resp) => (
            parse_http_portal(&resp, portal_url.trim()),
            Some(start.elapsed().as_millis() as u64),
        ),
        Err(_) => (
            PortalCheckResult {
                state: PortalState::Suspected,
                url: None,
            },
            Some(start.elapsed().as_millis() as u64),
        ),
    }
}

/// Queries `egress_url` on demand using `curl --interface <default_dev>` for
/// both `http://` and `https://` so split-tunnel egress always reflects the
/// non-VPN default link and chunked responses decode cleanly. Never caches or
/// logs the returned IP.
pub fn fetch_egress_ip(
    egress_url: &str,
    default_dev: Option<&str>,
    timeout: Duration,
) -> Result<String> {
    let url = egress_url.trim();
    if url.is_empty() {
        return Err(anyhow!(
            "network.egress_url is not set in ~/.config/tablet/config.toml"
        ));
    }
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(anyhow!("egress_url must start with http:// or https://"));
    }
    let secs = timeout.as_secs().max(1).to_string();
    let mut cmd = std::process::Command::new("curl");
    cmd.args(["-fsS", "--max-time", &secs]);
    if let Some(dev) = default_dev.filter(|d| !d.is_empty()) {
        cmd.args(["--interface", dev]);
    }
    cmd.args(["--", url]);
    let out = cmd.output().map_err(|e| anyhow!("curl failed: {e}"))?;
    if !out.status.success() {
        return Err(anyhow!("egress lookup failed"));
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let trimmed = body.trim();
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| anyhow!("egress endpoint did not return a valid IP address"))
}
