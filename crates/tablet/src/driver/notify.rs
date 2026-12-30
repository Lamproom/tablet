//! Best-effort desktop notifications via `org.freedesktop.Notifications`
//! (Telegraph or any Freedesktop notification daemon). Runs on a helper thread
//! with a short timeout and never stalls Tablet.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tablet_core::state::NoticeEvent;
use zbus::Connection;

fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Opens the drawer, for the button on a notification.
pub type Open = Arc<dyn Fn() + Send + Sync>;

pub fn send_async(notice: NoticeEvent, desktop: BTreeMap<String, String>, open: Open) {
    // Keep isolated dev/test daemons from alerting on the live desktop unless opted in.
    if std::env::var_os("TABLET_RUNTIME_DIR").is_some()
        && std::env::var_os("TABLET_NOTIFY_ALLOW").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("notify".into())
        .spawn(move || {
            let _ = send(&notice, &desktop, open);
        });
}

/// The connection that hears the buttons, once a notification had one: they
/// are told to the one that sent it.
static LISTENING: Mutex<Option<Connection>> = Mutex::new(None);
/// The notifications with a button, newest last, each with who showed it: a
/// notification daemon that starts again counts from one again.
static OURS: Mutex<VecDeque<(String, u32)>> = Mutex::new(VecDeque::new());

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Hears the buttons on `conn` until the bus goes away.
fn listen(conn: &Connection, open: Open) -> zbus::Result<()> {
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .interface("org.freedesktop.Notifications")
        .member("ActionInvoked")
        .path("/org/freedesktop/Notifications")
        .build()?;
    let mut stream = zbus::block_on(zbus::MessageStream::for_match_rule(
        rule,
        conn,
        std::num::NonZeroUsize::new(16),
    ))?;
    std::thread::Builder::new()
        .name("notify-open".into())
        .spawn(move || {
            zbus::block_on(async {
                use futures_core::Stream;
                while let Some(m) =
                    std::future::poll_fn(|cx| std::pin::Pin::new(&mut stream).poll_next(cx)).await
                {
                    let Ok(m) = m else { continue };
                    let from = sender(&m);
                    if let Ok((id, _)) = m.body().deserialize::<(u32, String)>()
                        && lock(&OURS).contains(&(from, id))
                    {
                        open();
                    }
                }
            });
            *lock(&LISTENING) = None;
        })?;
    Ok(())
}

fn sender(m: &zbus::Message) -> String {
    m.header()
        .sender()
        .map(|s| s.to_string())
        .unwrap_or_default()
}

fn send(notice: &NoticeEvent, desktop: &BTreeMap<String, String>, open: Open) -> zbus::Result<()> {
    if !notice.opens {
        let conn = connect(desktop)?;
        return notify(&conn, notice).map(|_| ());
    }
    let conn = {
        let mut l = lock(&LISTENING);
        match &*l {
            Some(c) => c.clone(),
            None => {
                let c = connect(desktop)?;
                // Before it is shown, so no press is missed.
                listen(&c, open)?;
                l.insert(c).clone()
            }
        }
    };
    let id = notify(&conn, notice)?;
    let mut ours = lock(&OURS);
    ours.push_back(id);
    if ours.len() > 32 {
        ours.pop_front();
    }
    Ok(())
}

fn connect(desktop: &BTreeMap<String, String>) -> zbus::Result<Connection> {
    let addr = desktop
        .get("DBUS_SESSION_BUS_ADDRESS")
        .cloned()
        .or_else(|| std::env::var("DBUS_SESSION_BUS_ADDRESS").ok());
    let builder = match addr {
        Some(a) => zbus::connection::Builder::address(a.as_str()),
        None => zbus::connection::Builder::session(),
    };
    zbus::block_on(builder.method_timeout(Duration::from_secs(2)).build())
}

/// Who shows it, and the number it got.
fn notify(conn: &Connection, notice: &NoticeEvent) -> zbus::Result<(String, u32)> {
    let urgency: u8 = match notice.urgency {
        "low" => 0,
        "critical" => 2,
        _ => 1,
    };
    let mut hints: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    hints.insert("urgency", zbus::Variant::from(urgency));
    // Never Connect: that takes a look at what asks for it.
    let actions: Vec<&str> = if notice.opens {
        vec!["default", "Open", "open", "Open"]
    } else {
        vec![]
    };
    let body = escape_markup(&notice.body);
    let reply = zbus::block_on(conn.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &(
            "Tablet",
            0u32,
            "lamproom-tablet",
            notice.summary.as_str(),
            body.as_str(),
            actions,
            hints,
            -1i32,
        ),
    ))?;
    Ok((sender(&reply), reply.body().deserialize()?))
}
