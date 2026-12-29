//! Best-effort desktop notifications via `org.freedesktop.Notifications`
//! (Telegraph or any Freedesktop notification daemon). Runs on a helper thread
//! with a short timeout and never stalls Tablet.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::time::Duration;
use tablet_core::state::NoticeEvent;

fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn send_async(notice: NoticeEvent, desktop: BTreeMap<String, String>) {
    // Keep isolated dev/test daemons from alerting on the live desktop unless opted in.
    if std::env::var_os("TABLET_RUNTIME_DIR").is_some()
        && std::env::var_os("TABLET_NOTIFY_ALLOW").as_deref() != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("notify".into())
        .spawn(move || {
            let _ = send(&notice, &desktop);
        });
}

fn send(notice: &NoticeEvent, desktop: &BTreeMap<String, String>) -> zbus::Result<()> {
    let addr = desktop
        .get("DBUS_SESSION_BUS_ADDRESS")
        .cloned()
        .or_else(|| std::env::var("DBUS_SESSION_BUS_ADDRESS").ok());
    let builder = match addr {
        Some(a) => zbus::connection::Builder::address(a.as_str()),
        None => zbus::connection::Builder::session(),
    };
    let conn = zbus::block_on(builder.method_timeout(Duration::from_secs(2)).build())?;
    let urgency: u8 = match notice.urgency {
        "low" => 0,
        "critical" => 2,
        _ => 1,
    };
    let mut hints: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    hints.insert("urgency", zbus::Variant::from(urgency));
    let actions: Vec<&str> = vec![];
    let body = escape_markup(&notice.body);
    zbus::block_on(conn.call_method(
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
    Ok(())
}
