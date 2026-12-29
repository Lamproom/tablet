//! openvpn3-linux on the system bus, and systemd-resolved for the tunnel's
//! DNS.
//!
//! Sessions are followed through openvpn3's signals (`SessionManagerEvent`,
//! `StatusChange`, `PropertiesChanged`) and the bus's `NameOwnerChanged`.
//! openvpn3 does not promise to send every status change to every listener,
//! so the daemon also reads sessions every few seconds while one exists.
//! openvpn3 is never started just to be asked.

use super::dbus;
use super::{Driver, Signal, Sink};
use anyhow::{Result, anyhow};
use futures_core::Stream;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tablet_core::checks::Dns;
use tablet_core::config::{Config, DoctorConfig};
use tablet_core::doctor::{self, Doctor};
use tablet_core::openvpn::{BUS, IFACE, MANAGER_PATH, Scan, Session, Status};
use zbus::message::Type as MsgType;
use zbus::{Connection, MatchRule, MessageStream};

pub struct Openvpn3 {
    /// For calls.
    conn: Connection,
    /// For signals. Not the same: anyone may fill a signal queue, and a full
    /// one holds up every reply behind it.
    signals: Connection,
}

/// Who may speak for openvpn3: the connection that owns its name. The
/// system bus lets any local user send any signal, to everyone or straight
/// to this connection, so a match rule alone proves nothing.
#[derive(Clone)]
struct Owner {
    known: Arc<Mutex<Option<String>>>,
    /// Where to ask the bus, which is never where the signals come in.
    calls: Connection,
}

impl Owner {
    /// The message came from openvpn3's session manager.
    async fn sent(&self, msg: &zbus::Message) -> bool {
        let header = msg.header();
        let Some(sender) = header.sender().map(|s| s.as_str()) else {
            return false;
        };
        if self
            .known
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(sender)
        {
            return true;
        }
        // A new session manager, or somebody else. Do not hold the mutex across await.
        let current = dbus::owner_async(&self.calls, BUS).await.ok().flatten();
        let matches = current.as_deref() == Some(sender);
        *self.known.lock().unwrap_or_else(|e| e.into_inner()) = current;
        matches
    }
}

impl Openvpn3 {
    pub fn connect() -> Result<Openvpn3> {
        Ok(Openvpn3 {
            conn: dbus::connect()?,
            signals: dbus::connect()?,
        })
    }
}

fn rule(iface: &str, member: &str) -> zbus::match_rule::Builder<'static> {
    MatchRule::builder()
        .msg_type(MsgType::Signal)
        .interface(iface.to_string())
        .member(member.to_string())
}

const SIGNAL_QUEUE: usize = 256;

fn match_rules() -> Result<Vec<MatchRule<'static>>> {
    Ok(vec![
        rule(IFACE, "SessionManagerEvent")
            .sender(BUS)
            .path(MANAGER_PATH.to_string())
            .build()?,
        rule(IFACE, "StatusChange")
            .sender(BUS)
            .path_namespace(MANAGER_PATH.to_string())
            .build()?,
        rule(dbus::PROPERTIES, "PropertiesChanged")
            .sender(BUS)
            .path_namespace(MANAGER_PATH.to_string())
            .build()?,
        rule(IFACE, "AttentionRequired")
            .sender(BUS)
            .path_namespace(MANAGER_PATH.to_string())
            .build()?,
        rule("org.freedesktop.DBus", "NameOwnerChanged")
            .sender("org.freedesktop.DBus")
            .path("/org/freedesktop/DBus")
            .arg(0, BUS)
            .build()?,
    ])
}

async fn add_matches(
    conn: &Connection,
    rules: &[MatchRule<'static>],
) -> std::result::Result<Vec<String>, (anyhow::Error, Vec<String>)> {
    let mut added = Vec::with_capacity(rules.len());
    for r in rules {
        let s = r.to_string();
        if let Err(e) = conn
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "AddMatch",
                &(s.as_str(),),
            )
            .await
        {
            return Err((e.into(), added));
        }
        added.push(s);
    }
    Ok(added)
}

async fn remove_matches(conn: &Connection, rules: &[String]) {
    for s in rules {
        let _ = conn
            .call_method(
                Some("org.freedesktop.DBus"),
                "/org/freedesktop/DBus",
                Some("org.freedesktop.DBus"),
                "RemoveMatch",
                &(s.as_str(),),
            )
            .await;
    }
}

async fn dispatch_signal(msg: zbus::Message, owner: &Owner, sink: &Sink) {
    if msg.message_type() != MsgType::Signal {
        return;
    }
    let header = msg.header();
    let iface = header.interface().map(|i| i.as_str()).unwrap_or_default();
    let member = header.member().map(|m| m.as_str()).unwrap_or_default();
    match (iface, member) {
        (IFACE, "SessionManagerEvent") => {
            if header.path().is_some_and(|p| p.as_str() == MANAGER_PATH) && owner.sent(&msg).await {
                sink(Signal::Rescan);
            }
        }
        (IFACE, "StatusChange") => {
            if !owner.sent(&msg).await {
                return;
            }
            let Some(path) = header.path().map(|p| p.to_string()) else {
                return;
            };
            if path == MANAGER_PATH {
                return;
            }
            let Ok((major, minor, message)) = msg.body().deserialize::<(u32, u32, String)>() else {
                return;
            };
            sink(Signal::Status(
                path,
                Status {
                    major,
                    minor,
                    message,
                },
            ));
        }
        (dbus::PROPERTIES, "PropertiesChanged") | (IFACE, "AttentionRequired") => {
            if !owner.sent(&msg).await {
                return;
            }
            let Some(path) = header.path().map(|p| p.to_string()) else {
                return;
            };
            if path == MANAGER_PATH {
                return;
            }
            sink(Signal::Reread(path));
        }
        ("org.freedesktop.DBus", "NameOwnerChanged") => {
            // Only the bus itself can send as org.freedesktop.DBus.
            if header.sender().map(|s| s.as_str()) != Some("org.freedesktop.DBus") {
                return;
            }
            let Ok((name, _, new_owner)) = msg.body().deserialize::<(String, String, String)>()
            else {
                return;
            };
            if name == BUS {
                let mut known = owner.known.lock().unwrap_or_else(|e| e.into_inner());
                *known = (!new_owner.is_empty()).then_some(new_owner);
                drop(known);
                let sink = sink.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(200));
                    sink(Signal::Rescan);
                });
            }
        }
        _ => {}
    }
}

/// Watches all openvpn3 and bus name signals on one async loop.
fn watch_signals(conn: &Connection, owner: &Owner, sink: &Sink) -> Result<()> {
    let rules = match_rules()?;
    zbus::block_on(async {
        let mut stream = MessageStream::from(conn);
        stream.set_max_queued(NonZeroUsize::new(SIGNAL_QUEUE).expect("non-zero"));
        let added = match add_matches(conn, &rules).await {
            Ok(added) => added,
            Err((e, added)) => {
                // Drop the stream first so RemoveMatch replies cannot stall behind a full queue.
                drop(stream);
                remove_matches(conn, &added).await;
                return Err(e);
            }
        };
        // What changed before this could hear of it.
        sink(Signal::Rescan);
        while let Some(item) = std::future::poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await
        {
            if let Ok(msg) = item {
                dispatch_signal(msg, owner, sink).await;
            }
        }
        drop(stream);
        remove_matches(conn, &added).await;
        Err(anyhow!("the system bus closed"))
    })
}

/// Keeps the signal watcher alive; says [`Signal::Gone`] when the bus itself is.
fn keep(conn: Connection, owner: Owner, sink: Sink) {
    std::thread::Builder::new()
        .name("dbus-signals".into())
        .spawn(move || {
            loop {
                if let Err(e) = watch_signals(&conn, &owner, &sink) {
                    log!("tablet: signal watcher: {e:#}");
                }
                if !dbus::bus_alive(&conn) || !dbus::bus_alive(&owner.calls) {
                    log!("tablet: the system bus is gone");
                    sink(Signal::Gone);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        })
        .ok();
}

impl Driver for Openvpn3 {
    fn sessions(&self) -> Result<Option<Scan>> {
        dbus::sessions(&self.conn)
    }

    fn session(&self, path: &str) -> Result<Session> {
        dbus::session(&self.conn, path)
    }

    fn watch(&self, sink: Sink) {
        let owner = Owner {
            known: Arc::default(),
            calls: self.conn.clone(),
        };
        keep(self.signals.clone(), owner, sink);
    }

    /// `openvpn3 session-start --config <ovpn>`; openvpn3 opens the web
    /// sign-in page itself.
    fn start_command(&self, cfg: &Config, ovpn: &Path) -> Result<std::process::Command> {
        let cmd = crate::daemon::words(&cfg.openvpn3.command);
        let Some((program, args)) = cmd.split_first() else {
            return Err(anyhow!("openvpn3.command is empty"));
        };
        let mut c = std::process::Command::new(program);
        c.args(args).arg("session-start").arg("--config").arg(ovpn);
        Ok(c)
    }

    fn disconnect(&self, path: &str) -> Result<()> {
        dbus::session_call(&self.conn, path, "Disconnect")
    }

    fn link_dns(&self, device: &str) -> Result<Dns> {
        dbus::link_dns(&self.conn, device)
    }

    fn set_link_dns(
        &self,
        device: &str,
        servers: &[IpAddr],
        domains: &[(String, bool)],
        default_route: Option<bool>,
    ) -> Result<()> {
        super::resolved::set_link_dns_full(&self.conn, device, servers, domains, default_route)
    }

    fn resolver_unused(&self) -> Option<String> {
        dbus::resolver_unused(&self.conn)
    }

    fn examine(&self, cfg: &DoctorConfig, now: f64) -> Doctor {
        doctor::examine(cfg, now)
    }

    /// When `/etc/ld.so.cache` last changed: package managers run
    /// `ldconfig` after installing libraries.
    fn stamp(&self) -> Option<std::time::SystemTime> {
        doctor::ld_cache_stamp()
    }
}
