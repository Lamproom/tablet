//! Best-effort desktop notifications via `bar_anchor::notify`
//! (`org.freedesktop.Notifications`). Runs on a helper thread with a short
//! timeout and never stalls Tablet.

use bar_anchor::notify::{Notification, Urgency, send_with_bus, watch_actions};
use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tablet_core::state::NoticeEvent;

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

/// Whether the `ActionInvoked` watcher thread has been started.
static WATCHING: Mutex<bool> = Mutex::new(false);
/// The notifications with a button, newest last, each with who showed it: a
/// notification daemon that starts again counts from one again.
static OURS: Mutex<VecDeque<(String, u32)>> = Mutex::new(VecDeque::new());

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn ensure_watcher(bus_address: Option<&str>, open: Open) -> Result<(), String> {
    let mut watching = lock(&WATCHING);
    if *watching {
        return Ok(());
    }
    watch_actions(bus_address, move |sender, id, _key| {
        if lock(&OURS).contains(&(sender, id)) {
            open();
        }
    })?;
    *watching = true;
    Ok(())
}

fn send(
    notice: &NoticeEvent,
    desktop: &BTreeMap<String, String>,
    open: Open,
) -> Result<(), String> {
    let addr = desktop.get("DBUS_SESSION_BUS_ADDRESS").map(String::as_str);
    let urgency = match notice.urgency {
        "low" => Urgency::Low,
        "critical" => Urgency::Critical,
        _ => Urgency::Normal,
    };
    let mut notif = Notification::new("Tablet", notice.summary.as_str(), notice.body.as_str())
        .icon("lamproom-tablet")
        .urgency(urgency);
    if notice.opens {
        // Never Connect: that takes a look at what asks for it.
        notif = notif.action("default", "Open").action("open", "Open");
        ensure_watcher(addr, open)?;
        // Hold OURS across Notify so an immediate ActionInvoked cannot race registration.
        let mut ours = lock(&OURS);
        let sent = send_with_bus(addr, &notif, Duration::from_secs(2))?;
        ours.push_back((sent.sender, sent.id));
        if ours.len() > 32 {
            ours.pop_front();
        }
        return Ok(());
    }
    send_with_bus(addr, &notif, Duration::from_secs(2)).map(|_| ())
}
