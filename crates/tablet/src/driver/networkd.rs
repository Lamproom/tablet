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

/// `ifindex -> admin_state` (`configured`, `unmanaged`, etc.), or `None`
/// when networkd does not run.
pub type Links = Option<HashMap<i32, String>>;

/// What networkd says of the links, or `None` when it runs and does not
/// answer. Each link is a call of its own and a host may have hundreds, so
/// only the `physical` ones are asked about every time, and the others until
/// their state is `known` to be settled.
pub fn links(
    conn: &Connection,
    physical: &[i32],
    known: &mut HashMap<i32, String>,
) -> Option<Links> {
    let Some(owner) = dbus::owner(conn, BUS).ok()? else {
        known.clear();
        return Some(None);
    };
    let reply = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        PATH,
        Some(MANAGER),
        "ListLinks",
        &(),
    ))
    .ok()?;
    let rows: Vec<(i32, String, zbus::OwnedObjectPath)> = reply.body().deserialize().ok()?;
    known.retain(|idx, _| rows.iter().any(|(i, _, _)| i == idx));
    for (idx, _name, obj) in rows {
        let settled = known
            .get(&idx)
            .is_some_and(|s| matches!(s.as_str(), "configured" | "unmanaged"));
        if settled && !physical.contains(&idx) {
            continue;
        }
        let began = std::time::Instant::now();
        let reply = zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            obj.as_str(),
            Some(dbus::PROPERTIES),
            "Get",
            &("org.freedesktop.network1.Link", "AdministrativeState"),
        ));
        if reply.is_err() && began.elapsed() >= dbus::HUNG {
            return None;
        }
        if let Ok(r) = reply
            && let Ok(v) = r.body().deserialize::<zbus::OwnedVariant>()
            && let tablet_core::openvpn::Value::Str(s) = dbus::value(&v)
        {
            known.insert(idx, s);
        }
    }
    Some(Some(known.clone()))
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
