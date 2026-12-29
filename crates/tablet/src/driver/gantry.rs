//! Optional zero-child push to Gantry's `lamps.sock`. Best effort: if Gantry
//! is not running or closes the socket, Tablet ignores the error and `tablet bar`
//! continues working unchanged for Waybar.

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

type Slot = Arc<(Mutex<Option<(PathBuf, String)>>, Condvar)>;

fn sender() -> &'static Slot {
    static SLOT: OnceLock<Slot> = OnceLock::new();
    SLOT.get_or_init(|| {
        let slot: Slot = Arc::new((Mutex::new(None), Condvar::new()));
        let worker = Arc::clone(&slot);
        let _ = std::thread::Builder::new()
            .name("gantry-push".into())
            .spawn(move || {
                loop {
                    let item = {
                        let (lk, cv) = &*worker;
                        let mut guard = lk.lock().unwrap_or_else(|e| e.into_inner());
                        while guard.is_none() {
                            guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                        guard.take()
                    };
                    let Some((path, bar_line_json)) = item else {
                        continue;
                    };
                    let Ok(mut s) = UnixStream::connect(&path) else {
                        continue;
                    };
                    let _ = s.set_write_timeout(Some(Duration::from_millis(500)));
                    let payload = format!(r#"{{"id":"tablet","frame":{bar_line_json}}}"#);
                    let _ = writeln!(s, "{payload}");
                }
            });
        slot
    })
}

pub fn socket_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("GANTRY_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(dir).join("lamps.sock"));
    }
    if std::env::var_os("TABLET_RUNTIME_DIR").is_some() {
        return None;
    }
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(|d| PathBuf::from(d).join("gantry").join("lamps.sock"))
}

/// Queue the latest frame for the single ordered sender thread. Older unsent
/// frames are coalesced away so rapid changes never arrive out of order.
pub fn push_async(bar_line_json: String) {
    let Some(path) = socket_path() else {
        return;
    };
    if !path.exists() {
        return;
    }
    let (lk, cv) = &**sender();
    *lk.lock().unwrap_or_else(|e| e.into_inner()) = Some((path, bar_line_json));
    cv.notify_one();
}
