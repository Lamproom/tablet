//! WireGuard tunnel discovery and control for `[[profile]]` entries with
//! `wg = "<dev>"` or `wg = "~/wg0.conf"`.

use anyhow::{Result, anyhow};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use tablet_core::config::Config;
use tablet_core::network::LinkKind;
use tablet_core::openvpn::{Session, Status, minor};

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
    let out = Command::new(prog)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| anyhow!("{prog} failed to start: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(anyhow!(if err.is_empty() {
        format!("{prog} exited with {}", out.status)
    } else {
        err
    }))
}
