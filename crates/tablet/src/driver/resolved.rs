//! System-wide `systemd-resolved` inspection (never activates the service).

use super::dbus::{self, PROPERTIES, RESOLVED};
use anyhow::Result;
use std::collections::HashMap;
use std::net::IpAddr;
use tablet_core::checks::ip_from_bytes;
use tablet_core::network::{ResolverLink, ResolverSummary};
use tablet_core::openvpn::Value;
use zbus::{Connection, OwnedVariant};

const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVED_MANAGER: &str = "org.freedesktop.resolve1.Manager";
const RESOLVED_LINK: &str = "org.freedesktop.resolve1.Link";

/// The name `systemd-resolved`'s own DNS, of no link, goes by.
const GLOBAL: &str = "global";

/// Reads global and per-link `systemd-resolved` configuration without
/// starting `systemd-resolved` when it is not running. `names` are the
/// interfaces by index; only those with DNS of their own and the `default`
/// one are asked about, so a host full of containers costs nothing. `None`
/// when it runs and does not answer.
pub fn summary(
    conn: &Connection,
    names: &HashMap<i32, String>,
    default: Option<i32>,
) -> Option<ResolverSummary> {
    if !dbus::has_owner(conn, RESOLVED) {
        return Some(ResolverSummary::default());
    }
    let mgr_props = get_all(conn, RESOLVED_PATH, RESOLVED_MANAGER).ok()?;
    let mode = mgr_props
        .get("ResolvConfMode")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let llmnr_global = mgr_props
        .get("LLMNR")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mdns_global = mgr_props
        .get("MulticastDNS")
        .and_then(Value::as_str)
        .map(str::to_string);
    let fallback_servers = parse_dns_addr_list(mgr_props.get("FallbackDNS"));

    // Group manager DNS (`a(iiay)`) and Domains (`a(isb)`) by ifindex in one round-trip.
    let mut servers_by_idx: HashMap<i32, Vec<String>> = HashMap::new();
    if let Some(v) = mgr_props.get("DNS") {
        for e in v.as_list() {
            let l = e.as_list();
            let Some(idx) = l.first().and_then(Value::as_i64).map(|x| x as i32) else {
                continue;
            };
            if idx < 0 {
                continue;
            }
            if let Some(Value::Bytes(b)) = l.get(2)
                && let Some(ip) = ip_from_bytes(b)
            {
                servers_by_idx.entry(idx).or_default().push(ip.to_string());
            }
        }
    }
    let mut domains_by_idx: HashMap<i32, Vec<String>> = HashMap::new();
    if let Some(v) = mgr_props.get("Domains") {
        for e in v.as_list() {
            let l = e.as_list();
            let Some(idx) = l.first().and_then(Value::as_i64).map(|x| x as i32) else {
                continue;
            };
            if idx < 0 {
                continue;
            }
            if let Some(name) = l.get(1).and_then(Value::as_str) {
                let routing = l.get(2).and_then(Value::as_bool).unwrap_or(false);
                domains_by_idx.entry(idx).or_default().push(if routing {
                    format!("~{name}")
                } else {
                    name.to_string()
                });
            }
        }
    }

    let mut asked: Vec<i32> = servers_by_idx
        .keys()
        .chain(domains_by_idx.keys())
        .copied()
        .chain(default)
        .collect();
    asked.sort_unstable();
    asked.dedup();
    let mut links = vec![];
    for idx in asked {
        let Some(dev) = names.get(&idx) else {
            continue;
        };
        let began = std::time::Instant::now();
        let flags = link_flags(conn, idx);
        if flags.is_err() && began.elapsed() >= dbus::HUNG {
            return None;
        }
        // A link that went away meanwhile has none.
        let (default_route, llmnr, mdns) = flags.unwrap_or((false, None, None));
        let servers = servers_by_idx.remove(&idx).unwrap_or_default();
        let domains = domains_by_idx.remove(&idx).unwrap_or_default();
        if !servers.is_empty() || !domains.is_empty() || default_route {
            links.push(ResolverLink {
                ifindex: idx,
                device: dev.clone(),
                servers,
                domains,
                default_route,
                llmnr,
                mdns,
            });
        }
    }
    links.sort_by(|a, b| a.device.cmp(&b.device));
    // Asked beside the links that are a default, and so named after them.
    let servers = servers_by_idx.remove(&0).unwrap_or_default();
    let domains = domains_by_idx.remove(&0).unwrap_or_default();
    if !servers.is_empty() || !domains.is_empty() {
        links.push(ResolverLink {
            ifindex: 0,
            device: GLOBAL.into(),
            servers,
            domains,
            default_route: true,
            llmnr: None,
            mdns: None,
        });
    }
    Some(ResolverSummary {
        mode,
        llmnr_global,
        mdns_global,
        fallback_servers,
        links,
    })
}

/// Sets `DefaultRoute` on a link via `org.freedesktop.resolve1.Manager.SetLinkDefaultRoute`.
pub fn set_link_default_route(conn: &Connection, device: &str, enabled: bool) -> Result<()> {
    let idx =
        dbus::ifindex(device).ok_or_else(|| anyhow::anyhow!("there is no interface {device}"))?;
    zbus::block_on(conn.call_method(
        Some(RESOLVED),
        RESOLVED_PATH,
        Some(RESOLVED_MANAGER),
        "SetLinkDefaultRoute",
        &(idx, enabled),
    ))
    .map_err(|e| anyhow::anyhow!("systemd-resolved SetLinkDefaultRoute refused: {e}"))?;
    Ok(())
}

/// Sets DNS servers, routing/search domains, and optionally `DefaultRoute` on a link.
pub fn set_link_dns_full(
    conn: &Connection,
    device: &str,
    servers: &[IpAddr],
    domains: &[(String, bool)],
    default_route: Option<bool>,
) -> Result<()> {
    dbus::set_link_dns(conn, device, servers, domains)?;
    if let Some(dr) = default_route {
        // Non-fatal if older polkit rule omits set-default-route.
        if let Err(e) = set_link_default_route(conn, device, dr) {
            log!("tablet: {device}: {e:#}");
        }
    }
    Ok(())
}

fn link_flags(conn: &Connection, ifindex: i32) -> Result<(bool, Option<String>, Option<String>)> {
    let reply = zbus::block_on(conn.call_method(
        Some(RESOLVED),
        RESOLVED_PATH,
        Some(RESOLVED_MANAGER),
        "GetLink",
        &(ifindex,),
    ))?;
    let path: zbus::OwnedObjectPath = reply.body().deserialize()?;
    let props = get_all(conn, path.as_str(), RESOLVED_LINK)?;
    let dr = props
        .get("DefaultRoute")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let llmnr = props
        .get("LLMNR")
        .and_then(Value::as_str)
        .map(str::to_string);
    let mdns = props
        .get("MulticastDNS")
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok((dr, llmnr, mdns))
}

fn get_all(conn: &Connection, path: &str, iface: &str) -> Result<tablet_core::openvpn::Props> {
    let reply = zbus::block_on(conn.call_method(
        Some(RESOLVED),
        path,
        Some(PROPERTIES),
        "GetAll",
        &(iface,),
    ))?;
    let map: HashMap<String, OwnedVariant> = reply.body().deserialize()?;
    Ok(dbus::props(&map))
}

fn parse_dns_addr_list(v: Option<&Value>) -> Vec<String> {
    let Some(v) = v else { return vec![] };
    let mut out = vec![];
    for e in v.as_list() {
        let l = e.as_list();
        // FallbackDNS entries are `(iiay)` or `(iay)`.
        let bytes = l
            .iter()
            .find(|x| matches!(x, Value::Bytes(b) if b.len() == 4 || b.len() == 16));
        if let Some(Value::Bytes(b)) = bytes
            && let Some(ip) = ip_from_bytes(b)
        {
            let s = ip.to_string();
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    out
}
