//! The system bus: openvpn3's session manager and systemd-resolved. zbus is
//! async; every function here drives its call to the end on the calling
//! thread (`zbus::block_on`) with a 5 second method timeout, so a service
//! that hangs holds up only the thread that asked it. Signal handling runs
//! on the driver's async watcher loop.
//!
//! The bus is the system bus, or whatever `DBUS_SYSTEM_BUS_ADDRESS` names
//! (the end-to-end test runs a fake openvpn3 on a private bus).

use anyhow::{Result, anyhow};
use std::collections::HashMap;
use std::time::Duration;
use tablet_core::checks::Dns;
use tablet_core::openvpn::{BUS, IFACE, MANAGER_PATH, Props, Scan, Session, Value};
use zbus::{Connection, DynamicType, Message, OwnedVariant, Variant};

pub const PROPERTIES: &str = "org.freedesktop.DBus.Properties";
pub const RESOLVED: &str = "org.freedesktop.resolve1";
const RESOLVED_PATH: &str = "/org/freedesktop/resolve1";
const RESOLVED_MANAGER: &str = "org.freedesktop.resolve1.Manager";
const RESOLVED_LINK: &str = "org.freedesktop.resolve1.Link";

/// A call that failed after this long was not refused: nobody answered it.
/// Asking the same service more only waits longer.
pub const HUNG: Duration = Duration::from_secs(2);

/// A system-bus connection with a custom method-call timeout.
pub fn connect_timeout(timeout: Duration) -> Result<Connection> {
    Ok(zbus::block_on(
        zbus::connection::Builder::system()
            .method_timeout(timeout)
            .build(),
    )?)
}

/// A system-bus connection whose method calls give up after 5 seconds.
pub fn connect() -> Result<Connection> {
    connect_timeout(Duration::from_secs(5))
}

fn call<B>(
    conn: &Connection,
    bus: &str,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
) -> zbus::Result<Message>
where
    B: serde::ser::Serialize + DynamicType,
{
    zbus::block_on(conn.call_method(Some(bus), path, Some(iface), method, body))
}

/// A D-Bus value as the parsers' [`Value`].
pub fn value(v: &Variant) -> Value {
    match v {
        Variant::Bool(b) => Value::Bool(*b),
        Variant::U8(x) => Value::UInt(*x as u64),
        Variant::U16(x) => Value::UInt(*x as u64),
        Variant::U32(x) => Value::UInt(*x as u64),
        Variant::U64(x) => Value::UInt(*x),
        Variant::I16(x) => Value::Int(*x as i64),
        Variant::I32(x) => Value::Int(*x as i64),
        Variant::I64(x) => Value::Int(*x),
        Variant::Str(s) => Value::Str(s.to_string()),
        Variant::ObjectPath(p) => Value::Str(p.to_string()),
        Variant::Variant(inner) => value(inner),
        Variant::Array(a) => {
            let items = a.inner();
            if !items.is_empty() && items.iter().all(|x| matches!(x, Variant::U8(_))) {
                Value::Bytes(
                    items
                        .iter()
                        .filter_map(|x| match x {
                            Variant::U8(b) => Some(*b),
                            _ => None,
                        })
                        .collect(),
                )
            } else {
                Value::List(items.iter().map(value).collect())
            }
        }
        Variant::Structure(s) => Value::List(s.fields().iter().map(value).collect()),
        Variant::Dict(d) => Value::Dict(
            d.iter()
                .filter_map(|(k, v)| match k {
                    Variant::Str(k) => Some((k.to_string(), value(v))),
                    _ => None,
                })
                .collect(),
        ),
        _ => Value::Other,
    }
}

pub fn props(map: &HashMap<String, OwnedVariant>) -> Props {
    map.iter().map(|(k, v)| (k.clone(), value(v))).collect()
}

fn dbus_call<B>(conn: &Connection, method: &str, body: &B) -> Result<Message>
where
    B: serde::ser::Serialize + DynamicType,
{
    Ok(call(
        conn,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        method,
        body,
    )?)
}

/// The bus still answers.
pub fn bus_alive(conn: &Connection) -> bool {
    dbus_call(conn, "GetId", &()).is_ok()
}

/// Someone owns the name.
pub fn has_owner(conn: &Connection, name: &str) -> bool {
    owner(conn, name).is_ok_and(|o| o.is_some())
}

/// The connection that owns a name, or `None` when nobody does. An error is
/// the bus not answering, which says nothing either way.
///
/// openvpn3 is always called through its owner's unique name: a call to the
/// well-known name of a service nobody runs makes the bus start it, and
/// Tablet only starts openvpn3 when you connect.
/// Async version of [`owner`], for the signal watcher loop.
pub async fn owner_async(conn: &Connection, name: &str) -> Result<Option<String>> {
    match conn
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "GetNameOwner",
            &(name,),
        )
        .await
    {
        Ok(m) => Ok(Some(m.body().deserialize::<String>()?)),
        Err(e) => {
            let e: anyhow::Error = e.into();
            if no_owner(&e) { Ok(None) } else { Err(e) }
        }
    }
}

pub fn owner(conn: &Connection, name: &str) -> Result<Option<String>> {
    zbus::block_on(owner_async(conn, name))
}

/// zbus gives the bus's own errors as a type of its own or as a method error,
/// depending on the version; both spell the name.
fn no_owner(e: &anyhow::Error) -> bool {
    e.to_string()
        .contains("org.freedesktop.DBus.Error.NameHasNoOwner")
}

fn manager(conn: &Connection) -> Result<String> {
    owner(conn, BUS)?.ok_or_else(|| anyhow!("openvpn3's session manager is not running"))
}

async fn get_session_async(conn: &Connection, manager: &str, path: &str) -> Result<Session> {
    let reply = conn
        .call_method(Some(manager), path, Some(PROPERTIES), "GetAll", &(IFACE,))
        .await?;
    let map: HashMap<String, OwnedVariant> = reply.body().deserialize()?;
    Ok(Session::from_props(path, &props(&map)))
}

async fn collect_sessions<'a, F, Fut>(listed: &'a [String], mut fetch: F) -> Vec<Session>
where
    F: FnMut(&'a str) -> Fut,
    Fut: std::future::Future<Output = Result<Session>>,
{
    match listed {
        [] => vec![],
        [only] => match fetch(only).await {
            Ok(s) => vec![s],
            Err(e) => {
                log!("tablet: reading {only}: {e:#}");
                vec![]
            }
        },
        many => {
            let mut futs: Vec<_> = many
                .iter()
                .map(|path| (path.as_str(), Some(Box::pin(fetch(path)))))
                .collect();
            let mut out = vec![];
            std::future::poll_fn(|cx| {
                let mut pending = false;
                for (path, slot) in &mut futs {
                    let Some(fut) = slot.as_mut() else { continue };
                    match fut.as_mut().poll(cx) {
                        std::task::Poll::Ready(Ok(s)) => {
                            out.push(s);
                            *slot = None;
                        }
                        std::task::Poll::Ready(Err(e)) => {
                            log!("tablet: reading {path}: {e:#}");
                            *slot = None;
                        }
                        std::task::Poll::Pending => pending = true,
                    }
                }
                if pending {
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            })
            .await;
            out
        }
    }
}

/// One session, read whole.
pub fn session(conn: &Connection, path: &str) -> Result<Session> {
    let manager = manager(conn)?;
    zbus::block_on(get_session_async(conn, &manager, path))
}

/// Every session the session manager lists for this user, read whole.
/// `None` when the session manager is not running. A session that is listed
/// but cannot be read is still listed: one slow backend is not a session
/// that ended.
pub fn sessions(conn: &Connection) -> Result<Option<Scan>> {
    let Some(manager) = owner(conn, BUS)? else {
        return Ok(None);
    };
    let reply = call(
        conn,
        &manager,
        MANAGER_PATH,
        IFACE,
        "FetchAvailableSessions",
        &(),
    )?;
    let paths: Vec<zbus::OwnedObjectPath> = reply.body().deserialize()?;
    let listed: Vec<String> = paths.into_iter().map(|p| p.to_string()).collect();
    // Run all GetAll calls concurrently on one async loop so a hung backend
    // costs one timeout without spawning threads per session.
    let sessions = zbus::block_on(collect_sessions(&listed, |path| {
        get_session_async(conn, &manager, path)
    }));
    Ok(Some(Scan { listed, sessions }))
}

/// Calls a session method with no arguments: `Disconnect`, `Restart`.
pub fn session_call(conn: &Connection, path: &str, method: &str) -> Result<()> {
    let manager = manager(conn)?;
    call(conn, &manager, path, IFACE, method, &())
        .map_err(|e| anyhow!("openvpn3 refused {method}: {}", short(&e)))?;
    Ok(())
}

fn short(e: &zbus::Error) -> String {
    match e {
        zbus::Error::MethodError(name, Some(msg), _) => format!("{msg} ({name})"),
        zbus::Error::MethodError(name, None, _) => name.to_string(),
        other => other.to_string(),
    }
}

/// The resolved link object for an interface index.
fn link_path(conn: &Connection, ifindex: i32) -> Result<String> {
    let reply = call(
        conn,
        RESOLVED,
        RESOLVED_PATH,
        RESOLVED_MANAGER,
        "GetLink",
        &(ifindex,),
    )?;
    let p: zbus::OwnedObjectPath = reply.body().deserialize()?;
    Ok(p.to_string())
}

/// The interface's index, from sysfs.
pub fn ifindex(device: &str) -> Option<i32> {
    if device.is_empty() || device.contains('/') {
        return None;
    }
    std::fs::read_to_string(format!("/sys/class/net/{device}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// What systemd-resolved has on a device's link, or why that cannot be told.
pub fn link_dns(conn: &Connection, device: &str) -> Result<Dns> {
    let idx = ifindex(device).ok_or_else(|| anyhow!("there is no interface {device}"))?;
    if owner(conn, RESOLVED)?.is_none() {
        return Err(anyhow!("systemd-resolved is not running"));
    }
    let path = link_path(conn, idx)?;
    let reply = call(
        conn,
        RESOLVED,
        &path,
        PROPERTIES,
        "GetAll",
        &(RESOLVED_LINK,),
    )?;
    let map: HashMap<String, OwnedVariant> = reply.body().deserialize()?;
    let mut dns = Dns::from_props(&props(&map));
    // Not worth losing the rest over.
    if let Ok(domains) = resolved_property(conn, "Domains") {
        let name = |index: i32| ifname(index).unwrap_or_else(|| format!("link {index}"));
        dns.others = Dns::other_domains(&domains, idx)
            .into_iter()
            .map(|(index, domain)| (name(index), domain))
            .collect();
    }
    Ok(dns)
}

/// A property of systemd-resolved's manager.
fn resolved_property(conn: &Connection, name: &str) -> Result<Value> {
    let reply = call(
        conn,
        RESOLVED,
        RESOLVED_PATH,
        PROPERTIES,
        "Get",
        &(RESOLVED_MANAGER, name),
    )?;
    Ok(value(&*reply.body().deserialize::<OwnedVariant>()?))
}

/// The interface with that index, from sysfs.
fn ifname(index: i32) -> Option<String> {
    std::fs::read_dir("/sys/class/net")
        .ok()?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| ifindex(n) == Some(index))
}

/// Why programs here do not ask systemd-resolved, when they do not.
pub fn resolver_unused(conn: &Connection) -> Option<String> {
    let mode = resolved_property(conn, "ResolvConfMode").ok()?;
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    tablet_core::checks::resolver_unused(
        mode.as_str()?,
        &read("/etc/resolv.conf"),
        &read("/etc/nsswitch.conf"),
    )
}

/// Sets resolvers and domains (with whether each is routing-only) on a
/// device's link, as `resolvectl dns` and `resolvectl domain` do. Both
/// replace what is there, so hand in all of it. systemd-resolved asks
/// polkit; the rule in `packaging/polkit` allows it.
pub fn set_link_dns(
    conn: &Connection,
    device: &str,
    servers: &[std::net::IpAddr],
    domains: &[(String, bool)],
) -> Result<()> {
    let idx = ifindex(device).ok_or_else(|| anyhow!("there is no interface {device}"))?;
    let addrs: Vec<(i32, Vec<u8>)> = servers
        .iter()
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => (libc::AF_INET, v4.octets().to_vec()),
            std::net::IpAddr::V6(v6) => (libc::AF_INET6, v6.octets().to_vec()),
        })
        .collect();
    let denied = |e: zbus::Error| {
        let s = short(&e);
        if s.contains("AccessDenied")
            || s.contains("InteractiveAuthorizationRequired")
            || s.contains("NotAuthorized")
        {
            anyhow!(
                "systemd-resolved did not allow it; install packaging/polkit/50-tablet.rules ({s})"
            )
        } else {
            anyhow!("systemd-resolved refused: {s}")
        }
    };
    if !addrs.is_empty() {
        call(
            conn,
            RESOLVED,
            RESOLVED_PATH,
            RESOLVED_MANAGER,
            "SetLinkDNS",
            &(idx, addrs),
        )
        .map_err(denied)?;
    }
    if !domains.is_empty() {
        call(
            conn,
            RESOLVED,
            RESOLVED_PATH,
            RESOLVED_MANAGER,
            "SetLinkDomains",
            &(idx, domains),
        )
        .map_err(denied)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_session(path: &str) -> Session {
        Session {
            path: path.into(),
            ..Default::default()
        }
    }

    #[test]
    fn collect_sessions_handles_empty_single_and_many() {
        let none = zbus::block_on(collect_sessions(&[], |p| async { Ok(fake_session(p)) }));
        assert!(none.is_empty());

        let one = vec!["/net/openvpn/v3/sessions/s1".to_string()];
        let single = zbus::block_on(collect_sessions(&one, |p| async { Ok(fake_session(p)) }));
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].path, one[0]);

        let many = vec![
            "/net/openvpn/v3/sessions/s1".to_string(),
            "/net/openvpn/v3/sessions/bad".to_string(),
            "/net/openvpn/v3/sessions/s2".to_string(),
        ];
        let got = zbus::block_on(collect_sessions(&many, |p| {
            let p = p.to_string();
            async move {
                if p.ends_with("/bad") {
                    Err(anyhow!("slow backend"))
                } else {
                    Ok(fake_session(&p))
                }
            }
        }));
        let mut paths: Vec<_> = got.into_iter().map(|s| s.path).collect();
        paths.sort();
        assert_eq!(
            paths,
            vec!["/net/openvpn/v3/sessions/s1", "/net/openvpn/v3/sessions/s2"]
        );
    }
}
