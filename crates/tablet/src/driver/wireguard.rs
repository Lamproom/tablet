//! WireGuard tunnel discovery and control for `[[profile]]` entries with
//! `wg = "<dev>"` or `wg = "~/wg0.conf"`.

use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::io::{Read, Seek};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use tablet_core::config::Config;
use tablet_core::network::LinkKind;
use tablet_core::openvpn::{Session, Status, minor};
use tablet_core::{paths, text};

/// Builds synthetic `Session` entries for active WireGuard links matching
/// configured `wg` profiles so probes, DNS checks, `why`, and `need` work
/// identically to openvpn3 tunnels.
pub fn sessions(cfg: &Config, links: &[tablet_core::network::LinkView]) -> Vec<Session> {
    let mut out = vec![];
    for p in &cfg.profiles {
        if !p.is_wg() {
            continue;
        }
        let dev = p.wg_device();
        let Some(link) = links
            .iter()
            .find(|l| l.name == dev && l.kind == LinkKind::WireGuard && l.admin_up)
        else {
            continue;
        };
        let mut stats = BTreeMap::new();
        stats.insert("BYTES_IN".to_string(), link.counters.rx_bytes as i64);
        stats.insert("BYTES_OUT".to_string(), link.counters.tx_bytes as i64);
        out.push(Session {
            path: format!("wg:{dev}"),
            config_name: format!("wg:{dev}"),
            profile: Some(p.name.clone()),
            device: dev,
            status: Status {
                major: 2,
                minor: minor::CONN_CONNECTED,
                message: "wireguard".into(),
            },
            stats,
            ..Default::default()
        });
    }
    out
}

pub fn up(wg: &str) -> Result<()> {
    let raw = wg.trim();
    if raw.contains('/') || raw.ends_with(".conf") {
        let path = tablet_core::paths::expand(raw);
        run_ok("wg-quick", &["up", &path.display().to_string()])
    } else {
        // Try networkctl up first (systemd-networkd), then wg-quick.
        if run_ok("networkctl", &["up", raw]).is_ok() {
            return Ok(());
        }
        run_ok("wg-quick", &["up", raw])
    }
}

pub fn down(spec: &str) -> Result<()> {
    let raw = spec.trim().strip_prefix("wg:").unwrap_or(spec.trim());
    if raw.contains('/') || raw.ends_with(".conf") {
        let path = tablet_core::paths::expand(raw);
        return run_ok("wg-quick", &["down", &path.display().to_string()]);
    }
    if Path::new(raw).exists() {
        return run_ok("wg-quick", &["down", raw]);
    }
    if run_ok("networkctl", &["down", raw]).is_ok() {
        return Ok(());
    }
    run_ok("wg-quick", &["down", raw])
}

fn run_ok(prog: &str, args: &[&str]) -> Result<()> {
    // Its errors go to a file, not a pipe: what a `PostUp` leaves running holds
    // a pipe open for good, and a daemon that goes would break it and kill
    // `wg-quick` halfway, with its link still there.
    let mut said = unnamed().ok();
    let err = said.as_ref().and_then(|f| f.try_clone().ok());
    let status = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(err.map_or_else(Stdio::null, Stdio::from))
        .status()
        .map_err(|e| anyhow!("{prog} failed to start: {e}"))?;
    if status.success() {
        return Ok(());
    }
    let mut out = vec![];
    if let Some(f) = &mut said
        && f.rewind().is_ok()
    {
        let _ = f.read_to_end(&mut out);
    }
    let why = reason(&String::from_utf8_lossy(&out));
    Err(anyhow!(if why.is_empty() {
        format!("{prog} exited with {status}")
    } else {
        why
    }))
}

/// A file of ours that has no name, so it is gone with whoever has it open.
fn unnamed() -> std::io::Result<std::fs::File> {
    let dir = paths::state_dir();
    paths::private_dir(&dir)?;
    std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_TMPFILE)
        .open(dir)
}

/// Why `wg-quick` failed, from what it said, for the history and the bar:
/// without the commands it ran, and without the values `wg` quotes, which
/// may be the server or a private key.
fn reason(out: &str) -> String {
    let mut said: Vec<String> = vec![];
    for l in out.lines() {
        let l = text::clean(l);
        let l = match l.split_once(": `") {
            Some((what, _)) if !l.starts_with("wg-quick: ") => what,
            _ => &l,
        };
        let l = text::hide_servers(&text::redact(l), &[]);
        if !l.is_empty() && !l.starts_with("[#]") && said.last() != Some(&l) {
            said.push(l);
        }
    }
    said[said.len().saturating_sub(3)..].join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_says_why_and_no_secret() {
        let around = |what: &str| {
            reason(&format!(
                "[#] ip link add dev wg0 type wireguard\n[#] wg addconf wg0 /dev/fd/63\n\
                 {what}\nConfiguration parsing error\n[#] ip link delete dev wg0"
            ))
        };
        assert_eq!(
            around("Line unrecognized: `PrivatKey=c2VjcmV0'"),
            "Line unrecognized; Configuration parsing error"
        );
        assert_eq!(
            around(
                "Try again: `vpn.example.com:51820'. Trying again in 1.00 seconds...\n\
                 Try again: `vpn.example.com:51820'"
            ),
            "Try again; Configuration parsing error"
        );
        assert_eq!(
            reason("wg-quick: `wg0' already exists"),
            "wg-quick: `wg0' already exists"
        );
    }

    #[test]
    fn what_a_hook_leaves_running_is_not_waited_for() {
        let start = std::time::Instant::now();
        run_ok("sh", &["-c", "sleep 5 &"]).unwrap();
        let e = run_ok("sh", &["-c", "sleep 5 & echo no >&2; exit 1"]).unwrap_err();
        assert_eq!(e.to_string(), "no");
        assert!(start.elapsed() < std::time::Duration::from_secs(4));
    }
}
