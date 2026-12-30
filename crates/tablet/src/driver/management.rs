//! The community openvpn (2.6 and later) through its management interface:
//! Tablet's driver on Windows and macOS (ruled 2026-12-01).
//!
//! `tablet openvpn-start <ovpn>` (the start command) starts openvpn with a
//! management port on 127.0.0.1 and a password only this user can read,
//! leaves a note of the session in the state directory, and follows it
//! until it is connected or fails, printing the web sign-in page when the
//! server asks for one. How openvpn gets started is the platform's:
//!
//! - Windows: the OpenVPN interactive service (`\\.\pipe\openvpn\service`),
//!   which runs openvpn with the rights to set routes and DNS, no admin
//!   rights needed.
//! - macOS: Tablet's own root helper (`tablet helper`, run by launchd),
//!   since openvpn needs root there.
//! - Linux: openvpn3 is the driver; this one runs only for tests
//!   (`TABLET_DRIVER=management`), starting `$TABLET_OPENVPN` directly.
//!
//! The daemon follows every noted session on a connection of its own:
//! `state on` and `bytecount` give it the state and the counters as they
//! change, and `signal SIGTERM` ends one.

use super::{Driver, Signal, Sink};
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tablet_core::checks::Dns;
use tablet_core::config::{Config, DoctorConfig};
use tablet_core::doctor::Doctor;
use tablet_core::management::{Line, Live, parse};
use tablet_core::openvpn::{Kind, Scan, Session};

/// A session the start command left a note of: enough to find its
/// management port again after the daemon restarts.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Note {
    pub ovpn: String,
    pub port: u16,
    pub password: String,
    /// Unix seconds.
    pub created: f64,
    /// The server, from the profile's first `remote`.
    pub server: String,
    /// The start command still has it. It holds [`lock_file`] for as long as
    /// it runs, so a note that says this with the lock free is of a start
    /// that was cancelled or killed, and its openvpn is to end.
    #[serde(default)]
    pub starting: bool,
}

impl Note {
    pub fn path(&self) -> String {
        format!("mgmt:{}", self.port)
    }
}

fn notes_dir() -> PathBuf {
    tablet_core::paths::state_dir().join("sessions")
}

fn read_notes() -> Vec<Note> {
    let Ok(dir) = std::fs::read_dir(notes_dir()) else {
        return vec![];
    };
    dir.flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .filter_map(|e| serde_json::from_slice(&std::fs::read(e.path()).ok()?).ok())
        .collect()
}

fn note_file(port: u16) -> PathBuf {
    notes_dir().join(format!("{port}.json"))
}

/// Held by the start command while it runs; the system lets go of it however
/// that ends.
fn lock_file(port: u16) -> PathBuf {
    notes_dir().join(format!("{port}.lock"))
}

/// Nobody runs the start this note is of any more.
fn abandoned(note: &Note) -> bool {
    note.starting
        && match std::fs::File::open(lock_file(note.port)) {
            Ok(f) => f.try_lock().is_ok(),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        }
}

/// How long an openvpn whose start was cancelled may take to open its port.
/// Until it is told to go it waits (`--management-hold`), so one that never
/// does has nothing up.
const ORPHAN_FOR: f64 = 20.0;

/// Ends the openvpn of a start that was cancelled: it would go on with the
/// sign-in, and bring up a tunnel nobody follows.
fn end_orphan(note: &Note) {
    let told = Link::open(note.port, &note.password).and_then(|mut l| {
        l.send("signal SIGTERM")?;
        // Until it hangs up, or says no more: closing first could lose it.
        while l.line()?.is_some_and(|s| !s.is_empty()) {}
        Ok(())
    });
    match told {
        Ok(()) => log!("tablet: ended the openvpn of a cancelled start"),
        Err(_) if tablet_core::now() - note.created < ORPHAN_FOR => return,
        Err(e) => log!("tablet: the openvpn of a cancelled start: {e:#}"),
    }
    forget(note.port);
}

fn forget(port: u16) {
    let _ = std::fs::remove_file(lock_file(port));
    let _ = std::fs::remove_file(note_file(port));
    let _ = std::fs::remove_file(notes_dir().join(format!("{port}.pw")));
}

/// A connection to one session's management interface, signed in.
struct Link {
    reader: BufReader<TcpStream>,
    writer: Arc<Mutex<TcpStream>>,
}

impl Link {
    fn open(port: u16, password: &str) -> Result<Link> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
            .with_context(|| format!("no openvpn on management port {port}"))?;
        let mut link = Link {
            reader: BufReader::new(s.try_clone()?),
            writer: Arc::new(Mutex::new(s)),
        };
        // The password prompt ends without a newline: read what is there.
        lock(&link.writer).set_read_timeout(Some(Duration::from_secs(3)))?;
        link.reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(3)))?;
        let mut first = [0u8; 15];
        link.reader.read_exact(&mut first)?;
        if &first == b"ENTER PASSWORD:" {
            link.send(password)?;
        } else {
            bail!("openvpn on port {port} did not ask for its password");
        }
        Ok(link)
    }

    fn send(&mut self, cmd: &str) -> Result<()> {
        let mut w = lock(&self.writer);
        w.write_all(cmd.as_bytes())?;
        w.write_all(b"\n")?;
        Ok(w.flush()?)
    }

    /// The next line, or None when openvpn closed the connection.
    fn line(&mut self) -> Result<Option<String>> {
        let mut s = String::new();
        match self.reader.read_line(&mut s) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(s)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                Ok(Some(String::new()))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Ask for the state as it changes, the current state and the counters.
    fn follow(&mut self, every: u32) -> Result<()> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(Duration::from_secs(30)))?;
        self.send("state on all")?;
        self.send(&format!("bytecount {every}"))?;
        // A session that waits to be told to go.
        self.send("hold release")
    }
}

type Lives = Arc<Mutex<BTreeMap<u16, (Note, Live, Arc<Mutex<TcpStream>>)>>>;

pub struct Management {
    lives: Lives,
}

impl Management {
    pub fn new() -> Management {
        Management {
            lives: Lives::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Follows one noted session until its openvpn goes.
fn follow(note: Note, lives: Lives, sink: Sink) {
    let port = note.port;
    let path = note.path();
    let run = || -> Result<()> {
        let mut link = Link::open(port, &note.password)?;
        lock(&lives).insert(port, (note.clone(), Live::new(), link.writer.clone()));
        sink(Signal::Rescan);
        link.follow(5)?;
        while let Some(text) = link.line()? {
            if text.is_empty() {
                continue;
            }
            let line = parse(&text);
            if line == Line::Hold {
                link.send("hold release")?;
            }
            let changed = {
                let mut l = lock(&lives);
                let Some((_, live, _)) = l.get_mut(&port) else {
                    break;
                };
                let was = live.status.clone();
                let changed = live.take(&line);
                (changed, was != live.status, live.status.clone())
            };
            match changed {
                (_, true, status) => sink(Signal::Status(path.clone(), status)),
                (true, false, _) => sink(Signal::Reread(path.clone())),
                _ => {}
            }
        }
        Ok(())
    };
    if let Err(e) = run() {
        log!("tablet: management port {port}: {e:#}");
    }
    // Its openvpn is gone: so is the session.
    lock(&lives).remove(&port);
    if TcpStream::connect_timeout(
        &SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        Duration::from_millis(500),
    )
    .is_err()
    {
        forget(port);
    }
    sink(Signal::Rescan);
}

impl Driver for Management {
    fn sessions(&self) -> Result<Option<Scan>> {
        let l = lock(&self.lives);
        let sessions = l
            .values()
            .map(|(n, live, _)| live.session(&n.path(), &n.ovpn, &n.server, n.created))
            .collect();
        Ok(Some(Scan::of(sessions)))
    }

    fn session(&self, path: &str) -> Result<Session> {
        let l = lock(&self.lives);
        l.values()
            .find(|(n, _, _)| n.path() == path)
            .map(|(n, live, _)| live.session(&n.path(), &n.ovpn, &n.server, n.created))
            .ok_or_else(|| anyhow!("no session {path}"))
    }

    fn watch(&self, sink: Sink) {
        let lives = self.lives.clone();
        std::thread::spawn(move || {
            let mut following: BTreeMap<u16, std::thread::JoinHandle<()>> = BTreeMap::new();
            loop {
                following.retain(|_, h| !h.is_finished());
                for note in read_notes() {
                    if following.contains_key(&note.port) {
                        continue;
                    }
                    let (lives, sink) = (lives.clone(), sink.clone());
                    let port = note.port;
                    if note.starting {
                        if abandoned(&note) {
                            following.insert(port, std::thread::spawn(move || end_orphan(&note)));
                        }
                        continue;
                    }
                    following.insert(port, std::thread::spawn(move || follow(note, lives, sink)));
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
    }

    /// `tablet openvpn-start <ovpn> <seconds> <opener>`.
    fn start_command(&self, cfg: &Config, ovpn: &Path) -> Result<std::process::Command> {
        let exe = std::env::current_exe().context("finding my own binary")?;
        let mut c = std::process::Command::new(exe);
        c.arg("openvpn-start")
            .arg(ovpn)
            .arg(cfg.openvpn3.start_timeout.max(10).to_string())
            .arg(opener(&cfg.openvpn3.opener));
        Ok(c)
    }

    fn disconnect(&self, path: &str) -> Result<()> {
        // OpenVPN's management port serves one client at a time, so send
        // SIGTERM over the follower's existing connection.
        let writer = lock(&self.lives)
            .values()
            .find(|(n, _, _)| n.path() == path)
            .map(|(_, _, w)| w.clone())
            .ok_or_else(|| anyhow!("no session {path}"))?;
        let mut w = lock(&writer);
        w.write_all(b"signal SIGTERM\n")?;
        Ok(w.flush()?)
    }

    fn link_dns(&self, _device: &str) -> Result<Dns> {
        Err(anyhow!(
            "Tablet does not read the tunnel's DNS on {} yet",
            platform()
        ))
    }

    fn set_link_dns(
        &self,
        _device: &str,
        _servers: &[IpAddr],
        _domains: &[(String, bool)],
        _default_route: Option<bool>,
    ) -> Result<()> {
        Err(anyhow!(
            "Tablet does not set the tunnel's DNS on {} yet",
            platform()
        ))
    }

    fn examine(&self, _cfg: &DoctorConfig, now: f64) -> Doctor {
        Doctor {
            at: now,
            checked: 1,
            not_installed: launcher_missing().is_some(),
            unsupported: launcher_missing(),
            ..Default::default()
        }
    }

    fn stamp(&self) -> Option<std::time::SystemTime> {
        None
    }
}

fn platform() -> &'static str {
    if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "this platform"
    }
}

/// Why openvpn can't be started here, if it can't.
fn launcher_missing() -> Option<String> {
    #[cfg(windows)]
    {
        if !Path::new(r"\\.\pipe\openvpn\service").exists() {
            return Some(
                "the OpenVPN interactive service is not running (install OpenVPN 2.6 or later)"
                    .into(),
            );
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        if !Path::new(super::helper::SOCKET).exists() {
            return Some("Tablet's helper is not installed (`sudo tablet helper install`)".into());
        }
        None
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        std::env::var_os("TABLET_OPENVPN")
            .is_none()
            .then(|| "TABLET_OPENVPN names no openvpn to test with".into())
    }
}

/// What opens a page here: the configured opener, or this platform's own
/// when the config keeps the Linux default.
pub fn opener(configured: &str) -> String {
    match configured {
        "xdg-open" if cfg!(windows) => "explorer".into(),
        "xdg-open" if cfg!(target_os = "macos") => "open".into(),
        other => other.into(),
    }
}

/// A free port on 127.0.0.1.
fn free_port() -> Result<u16> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok(l.local_addr()?.port())
}

/// A password nobody can guess, from the OS's random source.
fn password() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    (0..4)
        .map(|i| {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(i);
            format!("{:016x}", h.finish())
        })
        .collect()
}

/// `tablet openvpn-start <ovpn>`: start openvpn for a profile and follow it
/// until it is connected (0) or has failed (1). The web sign-in page, when
/// the server wants one, is printed on a line of its own for the daemon to
/// open.
pub fn start(ovpn: &Path, timeout: Duration, opener: &str) -> Result<i32> {
    let ovpn = std::fs::canonicalize(ovpn)
        .with_context(|| format!("{} does not exist", ovpn.display()))?;
    let text = std::fs::read_to_string(&ovpn).unwrap_or_default();
    let server = tablet_core::openvpn::remotes(&text)
        .into_iter()
        .next()
        .unwrap_or_default();
    let dir = notes_dir();
    std::fs::create_dir_all(&dir)?;
    tablet_core::paths::private_dir(&dir)?;
    let port = free_port()?;
    let mut note = Note {
        ovpn: ovpn.to_string_lossy().into_owned(),
        port,
        password: password(),
        created: tablet_core::now(),
        server,
        starting: true,
    };
    let held = std::fs::File::create(lock_file(port))?;
    held.lock()?;
    let pw_file = dir.join(format!("{port}.pw"));
    write_private(&pw_file, &format!("{}\n", note.password))?;
    struct PortGuard(Option<u16>);
    impl Drop for PortGuard {
        fn drop(&mut self) {
            if let Some(port) = self.0 {
                forget(port);
            }
        }
    }
    let mut guard = PortGuard(Some(port));
    // Before openvpn runs, so whatever becomes of this process, the daemon
    // knows of it.
    write_private(&note_file(port), &serde_json::to_string(&note)?)?;
    launch(&ovpn, port, &note.password, &pw_file)?;
    println!(
        "started openvpn for {} (management port {port})",
        ovpn.display()
    );
    // openvpn takes a moment to open its port.
    let mut link = None;
    for _ in 0..50 {
        match Link::open(port, &note.password) {
            Ok(l) => {
                link = Some(l);
                break;
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    }
    let Some(mut link) = link else {
        bail!("openvpn did not open its management port");
    };
    link.follow(0)?;
    // Keep reads short so `timeout` is enforced promptly instead of waiting
    // on `follow`'s 30 s daemon timeout.
    link.reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_secs(2)))?;
    let deadline = std::time::Instant::now() + timeout;
    let mut live = Live::new();
    let mut shown_url = None;
    while std::time::Instant::now() < deadline {
        let Some(text) = link.line()? else {
            bail!("openvpn exited: {}", live.status.describe());
        };
        let line = parse(&text);
        if line == Line::Hold {
            link.send("hold release")?;
        }
        live.take(&line);
        if let Some(u) = &live.url
            && shown_url.as_ref() != Some(u)
        {
            println!("Sign in at {u}");
            let words: Vec<&str> = opener.split_whitespace().collect();
            if let Some((prog, rest)) = words.split_first()
                && let Err(e) = std::process::Command::new(prog).args(rest).arg(u).spawn()
            {
                eprintln!("could not open the sign-in page with {prog}: {e}");
            }
            shown_url = Some(u.clone());
        }
        match live.status.kind() {
            Kind::Connected => {
                // Only hand the session over once start() is done with the
                // port: OpenVPN's management interface serves one client at
                // a time.
                note.starting = false;
                if let Err(e) = write_private(&note_file(port), &serde_json::to_string(&note)?) {
                    let _ = link.send("signal SIGTERM");
                    return Err(e);
                }
                guard.0 = None;
                drop(link);
                println!("connected");
                return Ok(0);
            }
            Kind::Failed => {
                let _ = link.send("signal SIGTERM");
                eprintln!("{}", live.status.describe());
                return Ok(1);
            }
            Kind::Ended => {
                eprintln!("openvpn exited: {}", live.status.describe());
                return Ok(1);
            }
            _ => {}
        }
    }
    let _ = link.send("signal SIGTERM");
    bail!("not connected after {}s", timeout.as_secs())
}

fn write_private(path: &Path, text: &str) -> Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(path)
        .with_context(|| format!("writing {}", path.display()))?;
    f.write_all(text.as_bytes())?;
    Ok(())
}

/// openvpn's options for a session Tablet follows. On Windows its service
/// takes no others from somebody who is not an administrator.
pub fn openvpn_args(ovpn: &Path, port: u16, pw_file: &Path) -> Vec<String> {
    vec![
        "--config".into(),
        ovpn.to_string_lossy().into_owned(),
        "--management".into(),
        "127.0.0.1".into(),
        port.to_string(),
        pw_file.to_string_lossy().into_owned(),
        // Wait for Tablet before connecting, so nothing it says is missed.
        "--management-hold".into(),
        // A username and password come from Tablet, never a console.
        "--management-query-passwords".into(),
        // Exit, not retry, when the server refuses the sign-in.
        "--auth-retry".into(),
        "none".into(),
        // Tell the server this client can open a web sign-in page.
        "--setenv".into(),
        "IV_SSO".into(),
        "openurl,webauth,crtext".into(),
    ]
}

/// Starts openvpn for `ovpn`, the platform's way.
fn launch(ovpn: &Path, port: u16, password: &str, pw_file: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let _ = password;
        super::interactive::start(&openvpn_args(ovpn, port, pw_file))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = pw_file;
        super::helper::ask_start(ovpn, port, password)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = password;
        let args = openvpn_args(ovpn, port, pw_file);
        let prog = std::env::var_os("TABLET_OPENVPN")
            .ok_or_else(|| anyhow!("TABLET_OPENVPN names no openvpn to test with"))?;
        std::process::Command::new(prog)
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .context("starting openvpn")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_differ_and_are_long() {
        let (a, b) = (password(), password());
        assert_ne!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn openvpn_is_held_for_tablet_and_never_retries_a_refusal() {
        let a = openvpn_args(Path::new("/p/work.ovpn"), 7505, Path::new("/s/7505.pw"));
        let i = a.iter().position(|x| x == "--management").unwrap();
        assert_eq!(&a[i + 1..i + 4], ["127.0.0.1", "7505", "/s/7505.pw"]);
        assert!(a.contains(&"--management-hold".to_string()));
        let r = a.iter().position(|x| x == "--auth-retry").unwrap();
        assert_eq!(a[r + 1], "none");
    }

    /// `global_white_list` in openvpn's `openvpnserv/validate.c`: with any
    /// other option the service starts nothing for a standard user.
    #[test]
    fn windows_lets_a_standard_user_pass_every_option() {
        const LET: [&str; 17] = [
            "auth-retry",
            "config",
            "log",
            "log-append",
            "management",
            "management-forget-disconnect",
            "management-hold",
            "management-query-passwords",
            "management-query-proxy",
            "management-signal",
            "management-up-down",
            "mute",
            "setenv",
            "service",
            "verb",
            "pull-filter",
            "script-security",
        ];
        for a in openvpn_args(Path::new("work.ovpn"), 7505, Path::new("7505.pw")) {
            if let Some(name) = a.strip_prefix("--") {
                assert!(LET.contains(&name), "{a}");
            }
        }
    }
}
