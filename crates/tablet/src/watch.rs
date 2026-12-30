//! File changes from the system's file watcher (inotify on Linux, FSEvents
//! on macOS, ReadDirectoryChangesW on Windows), so the daemon sleeps until
//! the config changes instead of checking it on a timer.
//!
//! The directory is watched, not the file: most editors save by writing a
//! new file and renaming it over the old one, which a watch on the old file
//! never sees.

use notify::event::{AccessKind, AccessMode, EventKind, ModifyKind};
use notify::{RecursiveMode, Watcher};
use std::path::Path;
use std::sync::mpsc;

/// An event that means the file has new contents or is gone. On Linux a
/// write counts once the writer closes the file, so a half-written config
/// is never read (a new file is created before it has anything in it; a new
/// link is whole at once); other systems only say that it was modified.
fn finished(kind: &EventKind, link: bool) -> bool {
    match kind {
        EventKind::Create(_) => link || !cfg!(target_os = "linux"),
        EventKind::Remove(_) => true,
        EventKind::Modify(ModifyKind::Name(_)) => true,
        EventKind::Access(AccessKind::Close(AccessMode::Write)) => true,
        EventKind::Modify(_) => !cfg!(target_os = "linux"),
        _ => false,
    }
}

/// Where a link leads, also while nothing is there.
fn leads_to(file: &Path) -> Option<std::path::PathBuf> {
    let mut at = file.to_path_buf();
    // Links may go round.
    for _ in 0..16 {
        match std::fs::read_link(&at) {
            Ok(t) => at = at.parent()?.join(t),
            Err(_) => break,
        }
    }
    (at != file).then_some(at)
}

/// Calls `changed` whenever `file` is written, created, replaced or removed,
/// and once each time the watch on its directory starts (the file may have
/// changed while nothing watched it). A link's target is watched as well:
/// dot-files are often linked into place and edited where they are. Waits
/// for the directory to appear when it does not exist yet. Blocks for good;
/// run it on its own thread.
/// Returns only when the system's watcher cannot be used.
pub fn watch_file(file: &Path, changed: impl Fn()) {
    let (Some(dir), Some(name)) = (file.parent(), file.file_name()) else {
        return;
    };
    loop {
        let (tx, rx) = mpsc::channel();
        let Ok(mut w) = notify::recommended_watcher(tx) else {
            return;
        };
        if dir.is_dir() {
            if w.watch(dir, RecursiveMode::NonRecursive).is_err() {
                return;
            }
            let target = || std::fs::canonicalize(file).ok();
            let seen = target();
            let real = seen
                .clone()
                .or_else(|| leads_to(file))
                .filter(|t| t.parent() != Some(dir));
            // Its directory, or the nearest there is until that comes back.
            let near = || {
                let mut up = real.as_deref()?.ancestors().skip(1);
                up.find(|d| d.is_dir()).map(Path::to_path_buf)
            };
            let far = near();
            if let Some(d) = &far {
                // Not being able to only means a restart picks it up.
                let _ = w.watch(d, RecursiveMode::NonRecursive);
            }
            changed();
            for ev in &rx {
                let Ok(ev) = ev else { continue };
                let ours = ev
                    .paths
                    .iter()
                    .any(|p| p.file_name() == Some(name) || real.as_deref() == Some(p.as_path()));
                let link = ev.paths.iter().any(|p| p.is_symlink());
                if ours && finished(&ev.kind, link) {
                    changed();
                    // It may link somewhere else now: watch that instead.
                    if target().is_some() && target() != seen {
                        break;
                    }
                }
                // A watched directory itself went away. There may be another
                // in its place by now, which this watch is not on.
                let moved = matches!(
                    ev.kind,
                    EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_))
                );
                let watched = |p: &std::path::PathBuf| p == dir || Some(p) == far.as_ref();
                if !dir.is_dir() || near() != far || moved && ev.paths.iter().any(watched) {
                    break;
                }
            }
        } else {
            // Wait for the directory to be created, then watch it.
            let Some(parent) = dir.parent() else { return };
            if w.watch(parent, RecursiveMode::NonRecursive).is_err() {
                return;
            }
            while !dir.is_dir() {
                if rx.recv().is_err() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn next(rx: &mpsc::Receiver<()>) -> bool {
        rx.recv_timeout(Duration::from_secs(10)).is_ok()
    }

    #[test]
    fn sees_a_file_replaced_and_its_directory_made() {
        let root = std::env::temp_dir().join(format!("tablet-watch-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join("tablet");
        let file = dir.join("config.toml");
        let (tx, rx) = mpsc::channel();
        {
            let file = file.clone();
            std::thread::spawn(move || {
                watch_file(&file, || {
                    let _ = tx.send(());
                })
            });
        }
        std::thread::sleep(Duration::from_millis(300));
        // The directory appears: the watch starts and says so once.
        std::fs::create_dir_all(&dir).unwrap();
        assert!(next(&rx));
        std::thread::sleep(Duration::from_millis(300));
        // An editor's save: a new file renamed over the old one.
        let tmp = dir.join(".config.toml.swp");
        std::fs::write(&tmp, "x = 1\n").unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        assert!(next(&rx));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_directory_made_again_at_once_is_watched() {
        let root = std::env::temp_dir().join(format!("tablet-watch-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dir = root.join("tablet");
        let file = dir.join("config.toml");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "x = 1\n").unwrap();
        let (tx, rx) = mpsc::channel();
        {
            let file = file.clone();
            std::thread::spawn(move || {
                watch_file(&file, || {
                    let _ = tx.send(());
                    // Reading the config takes the daemon a moment.
                    std::thread::sleep(Duration::from_millis(400));
                })
            });
        }
        assert!(next(&rx));
        // Gone and back before the watch looks again.
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&file, "x = 2\n").unwrap();
        while rx.recv_timeout(Duration::from_secs(1)).is_ok() {}
        std::fs::write(&file, "x = 3\n").unwrap();
        assert!(next(&rx), "an edit in the new directory");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_file_whose_directory_went_and_came_back_is_watched() {
        let root = std::env::temp_dir().join(format!("tablet-watch-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (dir, repo) = (root.join("tablet"), root.join("dots/tablet"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("config.toml"), "x = 1\n").unwrap();
        let file = dir.join("config.toml");
        std::os::unix::fs::symlink(repo.join("config.toml"), &file).unwrap();
        let (tx, rx) = mpsc::channel();
        {
            let file = file.clone();
            std::thread::spawn(move || {
                watch_file(&file, || {
                    let _ = tx.send(std::fs::read_to_string(&file).unwrap_or_default());
                })
            });
        }
        let last = |rx: &mpsc::Receiver<String>| {
            let mut last = None;
            while let Ok(s) = rx.recv_timeout(Duration::from_secs(1)) {
                last = Some(s);
            }
            last
        };
        assert_eq!(last(&rx).as_deref(), Some("x = 1\n"));
        // A checkout of a branch without it, and back.
        std::fs::remove_dir_all(root.join("dots/tablet")).unwrap();
        assert_eq!(last(&rx).as_deref(), Some(""));
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("config.toml"), "x = 2\n").unwrap();
        assert_eq!(last(&rx).as_deref(), Some("x = 2\n"), "back again");
        std::fs::write(repo.join("config.toml"), "x = 3\n").unwrap();
        assert_eq!(last(&rx).as_deref(), Some("x = 3\n"), "edited after");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn only_finished_writes_count() {
        use notify::event::{CreateKind, DataChange, RenameMode};
        assert!(finished(&EventKind::Create(CreateKind::File), true));
        assert_eq!(
            finished(&EventKind::Create(CreateKind::File), false),
            !cfg!(target_os = "linux"),
            "nothing is in it yet"
        );
        assert!(finished(
            &EventKind::Modify(ModifyKind::Name(RenameMode::To)),
            false
        ));
        assert!(finished(
            &EventKind::Access(AccessKind::Close(AccessMode::Write)),
            false
        ));
        assert!(!finished(
            &EventKind::Access(AccessKind::Open(AccessMode::Any)),
            false
        ));
        assert_eq!(
            finished(
                &EventKind::Modify(ModifyKind::Data(DataChange::Content)),
                false
            ),
            !cfg!(target_os = "linux")
        );
    }
}
