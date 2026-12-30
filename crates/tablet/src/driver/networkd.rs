//! Read-only status and explicit `RenewLink`/`ReconfigureLink` calls for
//! `systemd-networkd` (`org.freedesktop.network1`). Never activates the service.

use super::dbus;
use anyhow::{Result, anyhow};
use std::collections::HashMap;
use zbus::Connection;

pub const BUS: &str = "org.freedesktop.network1";
const PATH: &str = "/org/freedesktop/network1";
const MANAGER: &str = "org.freedesktop.network1.Manager";

pub fn active(conn: &Connection) -> bool {
    dbus::has_owner(conn, BUS)
}

/// Returns `ifindex -> admin_state` (`configured`, `unmanaged`, etc.) from `ListLinks`.
pub fn link_states(conn: &Connection) -> HashMap<i32, String> {
    let mut out = HashMap::new();
    let Some(owner) = dbus::owner(conn, BUS).ok().flatten() else {
        return out;
    };
    let Ok(reply) = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        PATH,
        Some(MANAGER),
        "ListLinks",
        &(),
    )) else {
        return out;
    };
    let Ok(rows) = reply
        .body()
        .deserialize::<Vec<(i32, String, zbus::OwnedObjectPath)>>()
    else {
        return out;
    };
    for (idx, _name, obj) in rows {
        let began = std::time::Instant::now();
        let reply = zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            obj.as_str(),
            Some(dbus::PROPERTIES),
            "Get",
            &("org.freedesktop.network1.Link", "AdministrativeState"),
        ));
        if reply.is_err() && began.elapsed() >= dbus::HUNG {
            break;
        }
        if let Ok(r) = reply
            && let Ok(v) = r.body().deserialize::<zbus::OwnedVariant>()
            && let tablet_core::openvpn::Value::Str(s) = dbus::value(&v)
        {
            out.insert(idx, s);
        }
    }
    out
}

pub fn renew(conn: &Connection, device: &str) -> Result<()> {
    let owner =
        dbus::owner(conn, BUS)?.ok_or_else(|| anyhow!("systemd-networkd is not running"))?;
    let idx = dbus::ifindex(device).ok_or_else(|| anyhow!("there is no interface {device}"))?;
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        PATH,
        Some(MANAGER),
        "RenewLink",
        &(idx,),
    ))
    .map_err(|e| anyhow!("systemd-networkd refused RenewLink on {device}: {e}"))?;
    Ok(())
}

pub fn reconfigure(conn: &Connection, device: &str) -> Result<()> {
    let owner =
        dbus::owner(conn, BUS)?.ok_or_else(|| anyhow!("systemd-networkd is not running"))?;
    let idx = dbus::ifindex(device).ok_or_else(|| anyhow!("there is no interface {device}"))?;
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        PATH,
        Some(MANAGER),
        "ReconfigureLink",
        &(idx,),
    ))
    .map_err(|e| anyhow!("systemd-networkd refused ReconfigureLink on {device}: {e}"))?;
    Ok(())
}
