//! The daemon: follows the VPN client's sessions through its driver
//! (openvpn3 on the system bus, on Linux), checks that a connected tunnel
//! actually works, keeps an eye on the client's own health, serves the
//! socket, feeds the bar module, and starts the drawer the first time it is
//! asked for.
//!
//! The driver signals sessions coming, going and changing. openvpn3 does
//! not promise to send every status change to every listener, so while a
//! session exists its properties are also read every few seconds (one D-Bus
//! call each); with no session nothing is read, and openvpn3 is never
//! started just to be asked. Every D-Bus call, probe and command runs on a
//! helper thread or a client's connection thread, never under the lock that
//! feeds the bar.

use crate::driver::{self, Driver, Signal};
use anyhow::{Result, anyhow};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tablet_core::checks::{self, Report};
use tablet_core::config::Config;
use tablet_core::model::{Ask, Entry, Phase, Red, Snapshot};
use tablet_core::protocol::{Event, Reply, Request, SubKind};
use tablet_core::state::{Checking, Effect, Model};
use tablet_core::transport::{Guard, Listener, Stream};
use tablet_core::{now, paths};

/// How often a session's properties are read while one exists.
const WATCH_EVERY: Duration = Duration::from_secs(5);
/// How long after connecting (or coming back) the first check waits, so
/// the tunnel's routes and DNS are in place.
const FIRST_CHECK: Duration = Duration::from_secs(4);
/// How soon a failed check is repeated before the tunnel counts as stale.
const RECHECK: Duration = Duration::from_secs(15);
/// How often `/etc/ld.so.cache` is looked at for a library update.
const DOCTOR_EVERY: Duration = Duration::from_secs(60);
/// History lines kept on disk.
const HISTORY_KEEP: usize = 500;

pub(crate) struct State {
    pub(crate) m: Model,
    boards: Vec<Sub>,
    bars: Vec<Sub>,
    /// Whether a connected drawer reports itself visible on screen.
    board_visible: bool,
    /// Last snapshot sent to the drawer, for suppressing idle duplicates.
    last_board_snap: Option<Snapshot>,
    /// A show the drawer has not received yet because it is still starting.
    pending: Option<Event>,
    board_started: Option<Instant>,
    /// Detached drawer processes reaped via `try_wait` instead of dedicated threads.
    reap: Vec<std::process::Child>,
    /// When each profile is due a check.
    due: HashMap<String, Instant>,
    /// Settled agent requests, waiting for their connection to pick them up.
    resolved: HashMap<u64, Result<(), String>>,
    /// The DNS change that was refused for each profile, and why.
    refused_dns: HashMap<String, (String, String)>,
    /// Each profile's running `session-start`.
    children: HashMap<String, Running>,
    /// Each profile's running check, by its number, and what it is of.
    checking: HashMap<String, (u64, Checking)>,
    checks: u64,
    /// The desktop of whoever clicked last, for what is started on it: the
    /// daemon may have been started somewhere without one.
    desktop: BTreeMap<String, String>,
    /// Full captive-portal redirect URL kept privately inside the daemon.
    pub(crate) portal_url: Option<String>,
    pub(crate) lan_looks: Looks,
    doctor_looks: Looks,
}

/// Looks at one thing that may overlap (a timer's, and one you asked for): an
/// older one that ends later has nothing to say any more.
#[derive(Default)]
pub(crate) struct Looks {
    begun: u64,
    ended: u64,
}

impl Looks {
    pub(crate) fn begin(&mut self) -> u64 {
        self.begun += 1;
        self.begun
    }

    /// Whether what this one saw is the latest there is.
    pub(crate) fn end(&mut self, id: u64) -> bool {
        let latest = id > self.ended;
        self.ended = self.ended.max(id);
        latest
    }
}

/// A `session-start` under way.
struct Running {
    id: u64,
    child: Arc<Mutex<std::process::Child>>,
}

/// Something for the disk, done by [`keeper`]: the state lock feeds the bar
/// and is never held for a write.
enum Keep {
    History(Entry),
    Red(Vec<Red>),
}

/// Writes what is to be kept, in order.
fn keeper(rx: std::sync::mpsc::Receiver<Keep>) {
    for k in rx {
        match k {
            Keep::History(e) => append_history(&e),
            Keep::Red(red) => keep_red(&red),
        }
    }
}

pub struct Daemon {
    keep: std::sync::mpsc::Sender<Keep>,
    state: Mutex<State>,
    cv: Condvar,
    driver: Box<dyn Driver>,
    pub(crate) net: crate::daemon_net::NetHub,
    dirty: Mutex<Dirty>,
    dirty_cv: Condvar,
    /// The socket this daemon listens on, to notice that it is gone.
    socket: Option<(u64, u64)>,
    /// Monotonic origin and last time `state` was acquired, for non-blocking pings.
    started: Instant,
    heartbeat_ms: std::sync::atomic::AtomicU64,
}

type Shared = Arc<Daemon>;

impl Daemon {
    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.beat();
        guard
    }

    fn beat(&self) {
        self.heartbeat_ms.store(
            self.started.elapsed().as_millis() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn healthy(&self) -> bool {
        if self.state.try_lock().is_ok() {
            self.beat();
            return true;
        }
        let now_ms = self.started.elapsed().as_millis() as u64;
        let last_ms = self.heartbeat_ms.load(std::sync::atomic::Ordering::Relaxed);
        now_ms.saturating_sub(last_ms) < 15_000
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn send_line(s: &mut Stream, line: &str) -> bool {
    s.write_all(line.as_bytes())
        .and_then(|_| s.write_all(b"\n"))
        .and_then(|_| s.flush())
        .is_ok()
}

/// Lines a subscriber may fall behind by before it counts as stuck.
const SUB_QUEUE: usize = 64;

/// A bar or drawer subscription. Its own thread writes to the socket, so a
/// reader that stops reading never holds up the state lock.
struct Sub {
    tx: std::sync::mpsc::SyncSender<String>,
    writer: std::thread::JoinHandle<()>,
    /// The same connection, to notice that the reader is gone while there
    /// is nothing to write to it.
    peer: Option<Stream>,
}

impl Sub {
    fn new(mut s: Stream) -> Sub {
        let peer = s.try_clone().ok();
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(SUB_QUEUE);
        let writer = std::thread::spawn(move || {
            for line in rx {
                if !send_line(&mut s, &line) {
                    break;
                }
            }
        });
        Sub { tx, writer, peer }
    }

    fn gone(&self) -> bool {
        self.peer
            .as_ref()
            .is_some_and(tablet_core::transport::hung_up)
    }

    fn send(&self, line: &str) -> bool {
        self.tx.try_send(line.to_string()).is_ok()
    }

    fn finish(self) {
        let Sub { tx, writer, .. } = self;
        drop(tx);
        let _ = writer.join();
    }
}

fn broadcast(subs: &mut Vec<Sub>, line: &str) -> usize {
    subs.retain(|s| s.send(line));
    subs.len()
}

fn event_line(e: &Event) -> String {
    serde_json::to_string(e).unwrap_or_default()
}

fn load_history() -> Vec<Entry> {
    let bytes = std::fs::read(paths::history_file()).unwrap_or_default();
    let mut v = tablet_core::model::read_history(&bytes);
    if v.len() > HISTORY_KEEP {
        v.drain(..v.len() - HISTORY_KEEP);
        // Rewrite the file shorter, once, at start.
        let body: String = v
            .iter()
            .filter_map(|e| serde_json::to_string(e).ok())
            .map(|l| l + "\n")
            .collect();
        if let Err(e) = replace(&paths::history_file(), &body) {
            log!("tablet: shortening the history: {e}");
        }
    }
    v
}

fn append_history(e: &Entry) {
    let _ = paths::private_dir(&paths::state_dir());
    if let Ok(mut f) = paths::append(&paths::history_file())
        && let Ok(line) = serde_json::to_string(e)
    {
        let _ = writeln!(f, "{line}");
    }
    log!(
        "tablet: {}{}{}",
        if e.profile.is_empty() {
            String::new()
        } else {
            format!("{}: ", e.profile)
        },
        e.what,
        if e.detail.is_empty() {
            String::new()
        } else {
            format!(" ({})", e.detail)
        }
    );
}

fn load_red() -> Vec<Red> {
    std::fs::read_to_string(paths::red_file())
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Writes a file whole or not at all: a full disk or a kill halfway leaves
/// the one there was.
fn replace(file: &std::path::Path, body: &str) -> std::io::Result<()> {
    let tmp = file.with_extension("tmp");
    paths::private_dir(&paths::state_dir())?;
    let _ = std::fs::remove_file(&tmp);
    paths::append(&tmp)?.write_all(body.as_bytes())?;
    std::fs::rename(&tmp, file)
}

fn keep_red(red: &[Red]) {
    let write = || replace(&paths::red_file(), &serde_json::to_string(red)?);
    if let Err(e) = write() {
        log!("tablet: remembering what is red: {e}");
    }
}

/// Tells the drawer to exit and exits: a restart, or an upgrade replaced
/// this binary. Bars see their stream end and start the new daemon.
fn retire(st: &mut State) -> ! {
    // A start with no session yet would come up behind the next daemon's
    // back. One that has a session goes on (its sign-in may be waiting).
    for (profile, r) in st.children.drain() {
        if st.m.starting(&profile, r.id) {
            let _ = lock(&r.child).kill();
        }
    }
    let quit = event_line(&Event::Quit);
    for b in std::mem::take(&mut st.boards) {
        b.send(&quit);
        b.finish();
    }
    tablet_core::transport::leave();
    log!("tablet: exiting");
    std::process::exit(0)
}

/// No connect is under way, so exiting leaves nothing half done.
fn idle(st: &State) -> bool {
    st.children.is_empty() && !st.m.any_start()
}

/// Whether two snapshots are semantically identical (ignoring wall clock `now`).
fn same_snapshot(a: &Snapshot, b: &Snapshot) -> bool {
    a.version == b.version
        && a.lamp == b.lamp
        && a.word == b.word
        && a.profiles == b.profiles
        && a.others == b.others
        && a.asks == b.asks
        && a.doctor == b.doctor
        && a.history == b.history
        && a.openvpn3 == b.openvpn3
        && a.unknown == b.unknown
        && a.config_error == b.config_error
        && a.network == b.network
}

/// Clears board visibility tracking when no drawer remains connected.
fn sync_board_presence(st: &mut State) {
    if st.boards.is_empty() {
        st.board_visible = false;
        st.last_board_snap = None;
    }
}

/// Sends the current snapshot to subscribed drawers when `force` is set, or
/// when a drawer is visible and semantic state changed since the last push.
fn push_snapshot(st: &mut State, force: bool) {
    if st.boards.is_empty() {
        st.board_visible = false;
        st.last_board_snap = None;
        return;
    }
    if !force {
        if !st.board_visible {
            return;
        }
        if st
            .last_board_snap
            .as_ref()
            .is_some_and(|prev| same_snapshot(prev, &st.m.snap))
        {
            return;
        }
    }
    let mut snap = st.m.snap.clone();
    snap.now = now();
    let ev = event_line(&Event::Snapshot {
        snapshot: Box::new(snap),
    });
    if broadcast(&mut st.boards, &ev) == 0 {
        st.board_visible = false;
        st.last_board_snap = None;
    } else {
        st.last_board_snap = Some(st.m.snap.clone());
    }
}

/// Reaps any detached drawer child that has exited without blocking.
fn reap_children(st: &mut State) {
    st.reap.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
}

/// Recomputes the snapshot and pushes whatever changed.
pub(crate) fn refresh(d: &Shared, st: &mut State) {
    // An upgrade waits for a start under way, and for what it ends first.
    if idle(st) && paths::exe_replaced() {
        retire(st);
    }
    st.m.set_clock(now() - mono());
    let effects = st.m.refresh(mono());
    carry_out(d, st, effects);
    push_snapshot(st, false);
}

fn carry_out(d: &Shared, st: &mut State, effects: Vec<Effect>) {
    for e in effects {
        match e {
            Effect::Bar(line) => {
                broadcast(&mut st.bars, &line);
                #[cfg(target_os = "linux")]
                if st.m.cfg.network.gantry_push {
                    crate::driver::gantry::push_async(line);
                }
            }
            Effect::Notify(notice) => {
                #[cfg(target_os = "linux")]
                {
                    let d = d.clone();
                    let open = Arc::new(move || {
                        to_board(
                            &d,
                            Event::Show {
                                anchor: None,
                                tab: Some("now".into()),
                            },
                        );
                    });
                    crate::driver::notify::send_async(notice, st.desktop.clone(), open);
                }
                #[cfg(not(target_os = "linux"))]
                let _ = notice;
            }
            Effect::History(h) => {
                let _ = d.keep.send(Keep::History(h));
            }
            Effect::Red(red) => {
                let _ = d.keep.send(Keep::Red(red));
            }
            Effect::Check(p) => {
                st.due.insert(p, Instant::now() + FIRST_CHECK);
                d.cv.notify_all();
            }
            Effect::Resolve(id, r) => {
                st.resolved.insert(id, r);
                d.cv.notify_all();
            }
            // `launch_wg` takes a cancelled one down itself, once `wg-quick`
            // is done with it.
            Effect::End(path) if path.starts_with("wg:") => {}
            Effect::End(path) => {
                let d = d.clone();
                std::thread::spawn(move || {
                    if let Err(e) = d.driver.disconnect(&path) {
                        log!("tablet: ending a cancelled session: {e:#}");
                    }
                    rescan(&d);
                });
            }
        }
    }
}

/// The session with the profile that claims it. Asks the file system, so
/// never under the lock.
fn claimed(d: &Shared, mut s: tablet_core::openvpn::Session) -> tablet_core::openvpn::Session {
    let cfg = d.lock().m.cfg.clone();
    // Another user's session is not one of these, whatever it is called.
    s.foreign = !s.owner.is_none_or(|o| Some(o) == uid());
    s.profile = cfg.claim(&s.config_name).filter(|_| !s.foreign);
    s.remotes = s
        .profile
        .as_ref()
        .and_then(|n| cfg.profile(n))
        .filter(|p| !p.is_wg())
        .map(|p| remotes(&p.ovpn_path()))
        .unwrap_or_default();
    s
}

#[cfg(unix)]
fn uid() -> Option<u32> {
    // SAFETY: no arguments and no failure.
    Some(unsafe { libc::getuid() })
}

#[cfg(not(unix))]
fn uid() -> Option<u32> {
    None
}

/// Reads every session again. Never starts openvpn3: with nobody owning its
/// name there is nothing to read.
fn rescan(d: &Shared) {
    let read = d.lock().m.begin_read();
    match d.driver.sessions() {
        Ok(scan) => {
            let scan = scan.map(|mut x| {
                x.sessions = x.sessions.into_iter().map(|s| claimed(d, s)).collect();
                x
            });
            let mut st = d.lock();
            st.m.scan(read, scan, mono());
            // The kernel's links are no sign of a session manager.
            let wg = crate::daemon_net::fold_wireguard(&st.m.cfg, &st.m.network().links);
            st.m.wireguard(read, wg, mono());
            refresh(d, &mut st);
        }
        // Says nothing about which sessions exist: keep what is known, and
        // the clocks going.
        Err(e) => {
            log!("tablet: reading openvpn3's sessions: {e:#}");
            let mut st = d.lock();
            st.m.scan_failed();
            // WireGuard is the kernel's, which did answer.
            let wg = crate::daemon_net::fold_wireguard(&st.m.cfg, &st.m.network().links);
            st.m.wireguard(read, wg, mono());
            refresh(d, &mut st);
        }
    }
}

/// Reads one session again (after a signal about it).
fn reread(d: &Shared, path: &str) {
    let read = d.lock().m.begin_read();
    match d.driver.session(path) {
        Ok(s) => {
            let s = claimed(d, s);
            let mut st = d.lock();
            st.m.session(read, s, mono());
            refresh(d, &mut st);
        }
        // Gone between the signal and the read, or slow to answer.
        Err(_) => rescan(d),
    }
}

/// What has to be read again, for [`reader`].
#[derive(Default)]
struct Dirty {
    all: bool,
    paths: std::collections::BTreeSet<String>,
}

impl Daemon {
    fn mark(&self, f: impl FnOnce(&mut Dirty)) {
        f(&mut self.dirty.lock().unwrap_or_else(|e| e.into_inner()));
        self.dirty_cv.notify_one();
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn mark_all(&self) {
        self.mark(|q| q.all = true);
    }
}

/// Reads what the signals said has changed. One thread, so a burst of
/// signals becomes a few reads instead of a thread each.
fn reader(d: Shared) {
    loop {
        let todo = {
            let mut dirty = d.dirty.lock().unwrap_or_else(|e| e.into_inner());
            while !dirty.all && dirty.paths.is_empty() {
                dirty = d.dirty_cv.wait(dirty).unwrap_or_else(|e| e.into_inner());
            }
            std::mem::take(&mut *dirty)
        };
        if todo.all {
            rescan(&d);
        } else {
            for p in &todo.paths {
                reread(&d, p);
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// What the daemon does with each of the driver's signals. Reads run on
/// [`reader`], so a slow client never holds up the next signal.
fn on_signal(d: &Shared, sig: Signal) {
    match sig {
        Signal::Rescan => d.mark(|q| q.all = true),
        Signal::Reread(path) => d.mark(|q| {
            q.paths.insert(path);
        }),
        Signal::Status(path, status) => {
            let mut st = d.lock();
            if st.m.status(&path, status) {
                refresh(d, &mut st);
            }
            drop(st);
            // The counters and device may have changed too; read it whole.
            d.mark(|q| {
                q.paths.insert(path);
            });
        }
        Signal::Gone => retire(&mut d.lock()),
    }
}

/// Seconds of `clock`.
#[cfg(unix)]
fn clock_secs(clock: libc::clockid_t) -> f64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is a live local.
    unsafe {
        libc::clock_gettime(clock, &mut ts);
    }
    ts.tv_sec as f64 + ts.tv_nsec as f64 / 1e9
}

/// The model's clock: seconds that stand still while the machine sleeps.
pub(crate) fn mono() -> f64 {
    clocks().1
}

/// Two clocks in seconds: one that runs while the machine sleeps and one
/// that stops. They drift apart by however long it slept.
#[cfg(target_os = "linux")]
fn clocks() -> (f64, f64) {
    (
        clock_secs(libc::CLOCK_BOOTTIME),
        clock_secs(libc::CLOCK_MONOTONIC),
    )
}

#[cfg(target_os = "macos")]
fn clocks() -> (f64, f64) {
    (
        clock_secs(libc::CLOCK_MONOTONIC),
        clock_secs(libc::CLOCK_UPTIME_RAW),
    )
}

#[cfg(windows)]
fn clocks() -> (f64, f64) {
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;
    let mut unbiased = 0u64;
    // SAFETY: plain reads of the system's clocks into a live local.
    let ticks = unsafe {
        QueryUnbiasedInterruptTime(&mut unbiased);
        GetTickCount64()
    };
    (ticks as f64 / 1e3, unbiased as f64 / 1e7)
}

/// Reads sessions every few seconds while one exists (for the counters and
/// any status change openvpn3 did not signal), refreshes the timers
/// (grace periods), and notices a resume from suspend: the boot clock
/// jumps while the monotonic clock does not, and every tunnel is checked
/// a few seconds later.
fn watcher(d: Shared) {
    let mut last = clocks();
    let mut last_doctor_check: Option<Instant> = None;
    let mut seen_stamp: Option<Option<std::time::SystemTime>> = None;
    loop {
        if last_doctor_check.is_none_or(|t| t.elapsed() >= DOCTOR_EVERY) {
            last_doctor_check = Some(Instant::now());
            let stamp = d.driver.stamp();
            if seen_stamp.is_none() || stamp != seen_stamp.flatten() {
                seen_stamp = Some(stamp);
                let d2 = d.clone();
                std::thread::spawn(move || examine(&d2));
            }
        }
        std::thread::sleep(WATCH_EVERY);
        {
            let mut st = d.lock();
            reap_children(&mut st);
            st.bars.retain(|s| !s.gone());
            st.boards.retain(|s| !s.gone());
            sync_board_presence(&mut st);
        }
        let now_clocks = clocks();
        let slept = (now_clocks.0 - last.0) - (now_clocks.1 - last.1);
        last = now_clocks;
        if slept > 10.0 {
            log!("tablet: resumed after {:.0}s asleep; checking", slept);
            let mut st = d.lock();
            let up: Vec<String> =
                st.m.snap
                    .profiles
                    .iter()
                    .filter(|p| p.phase.up())
                    .map(|p| p.name.clone())
                    .collect();
            for p in up {
                // Until then nobody knows.
                st.m.unchecked(&p);
                st.due.insert(p, Instant::now() + FIRST_CHECK);
            }
            refresh(&d, &mut st);
            d.cv.notify_all();
            drop(st);
            crate::daemon_net::refresh_network(&d);
            d.net.trigger_lan_check();
            continue;
        }
        if tablet_core::transport::socket_id() != d.socket {
            let mut st = d.lock();
            if idle(&st) {
                log!("tablet: the socket is gone; nobody can reach this daemon");
                retire(&mut st);
            }
        }
        // Looked up before the lock: it reads files. Only needed while a session is up.
        let any_up = d.lock().m.snap.profiles.iter().any(|p| p.phase.up());
        let offline = if any_up { offline(&d) } else { false };
        let (busy, has_timers) = {
            let mut st = d.lock();
            st.m.set_offline(offline);
            let busy = st.m.watching()
                || st.m.snap.profiles.iter().any(|p| p.busy.is_some())
                || !st.children.is_empty();
            (busy, st.m.has_timers())
        };
        if busy {
            rescan(&d);
        } else if has_timers {
            let mut st = d.lock();
            refresh(&d, &mut st);
        } else if paths::exe_replaced() {
            let mut st = d.lock();
            if idle(&st) {
                retire(&mut st);
            }
        }
    }
}

/// The interfaces of our own tunnels. A WireGuard profile's has its name
/// before it is up.
pub(crate) fn tunnels(st: &State) -> Vec<String> {
    st.m.snap
        .profiles
        .iter()
        .filter_map(|p| p.session.as_ref().map(|s| s.device.clone()))
        .filter(|dev| !dev.is_empty())
        .chain(
            st.m.cfg
                .profiles
                .iter()
                .filter(|p| p.is_wg())
                .map(|p| p.wg_device()),
        )
        .collect()
}

/// This machine has no way out besides its tunnels. Netlink says so where
/// there is one: its answer has more to it than `/proc/net/route`, and two
/// that differ would take turns.
fn offline(d: &Shared) -> bool {
    let tunnels = {
        let st = d.lock();
        let net = st.m.network();
        if !net.backend.is_empty() {
            return net.offline();
        }
        tunnels(&st)
    };
    let tunnels: Vec<&str> = tunnels.iter().map(String::as_str).collect();
    checks::offline(&tunnels)
}

/// A profile's check under way. Over when it is dropped, however it ends.
struct Check<'a> {
    d: &'a Shared,
    profile: &'a str,
    id: u64,
}

impl Drop for Check<'_> {
    fn drop(&mut self) {
        let mut st = self.d.lock();
        if st
            .checking
            .get(self.profile)
            .is_some_and(|c| c.0 == self.id)
        {
            st.checking.remove(self.profile);
        }
        self.d.cv.notify_all();
    }
}

fn wait<'a>(d: &'a Shared, st: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
    d.cv.wait_timeout(st, Duration::from_secs(1))
        .map(|(g, _)| g)
        .unwrap_or_else(|e| e.into_inner().0)
}

/// Runs one profile's checks: its DNS, then its probes in parallel (their
/// names are looked up with that DNS). One runs at a time: whoever asks for
/// another meanwhile shares its answer, so one bad moment counts once. A
/// tunnel that is not up is not checked: its names would be looked up, and
/// its hosts called, outside of it. Call it on a helper thread.
pub(crate) fn run_checks(d: &Shared, profile: &str) {
    let (p, of, device, timeout, id) = {
        let mut st = d.lock();
        loop {
            if !matches!(st.m.phase(profile), Phase::Held | Phase::Stale) {
                return;
            }
            let Some((id, of)) = st.checking.get(profile).cloned() else {
                break;
            };
            let same = of == st.m.check_of(profile);
            while st.checking.get(profile).is_some_and(|c| c.0 == id) {
                st = wait(d, st);
            }
            if same {
                return;
            }
        }
        let Some(p) = st.m.cfg.profile(profile).cloned() else {
            return;
        };
        let device =
            st.m.snap
                .profile(profile)
                .and_then(|v| v.session.as_ref())
                .map(|s| s.device.clone())
                .unwrap_or_default();
        let timeout = Duration::from_secs(st.m.cfg.checks.timeout);
        let of = st.m.checking(profile);
        st.checks += 1;
        let id = st.checks;
        st.checking.insert(profile.to_string(), (id, of.clone()));
        refresh(d, &mut st);
        (p, of, device, timeout, id)
    };
    let _under_way = Check { d, profile, id };
    let mut r = Report::default();
    if checks::is_interface(&device) {
        r.device = device.clone();
    } else if !device.is_empty() {
        r.no_device = Some(device.clone());
    }
    if !device.is_empty() {
        check_dns(d, &p, &device, &mut r);
    }
    let handles: Vec<_> = p
        .probes
        .iter()
        .cloned()
        .map(|t| std::thread::spawn(move || checks::probe(&t, timeout)))
        .collect();
    r.probes = handles.into_iter().filter_map(|h| h.join().ok()).collect();
    r.at = now();
    r.offline = offline(d);
    let mut st = d.lock();
    st.m.checked(profile, &of, r);
    refresh(d, &mut st);
    check_again(d, &mut st, profile);
}

/// When a profile that was just checked is checked next: soon when that went
/// badly, else every `checks.every` seconds.
fn check_again(d: &Shared, st: &mut State, profile: &str) {
    if !st.m.phase(profile).up() {
        return;
    }
    let every = st.m.cfg.checks.every;
    let shaky = st.m.snap.profile(profile).is_some_and(|v| {
        v.phase == Phase::Stale
            || v.health == checks::Health::Failing
            || (v.phase == Phase::Held && !v.usable && v.checks.is_some())
    });
    let next = if shaky {
        RECHECK
    } else if every > 0 {
        Duration::from_secs(every)
    } else {
        return;
    };
    let at = Instant::now() + next;
    let due = st.due.entry(profile.to_string()).or_insert(at);
    *due = (*due).min(at);
    d.cv.notify_all();
}

/// The DNS half of a check.
fn check_dns(d: &Shared, p: &tablet_core::config::Profile, device: &str, r: &mut Report) {
    link_dns(d, p, device, r);
    if r.dns_unknown.is_none() && !(p.dns.is_empty() && p.zones.is_empty()) {
        // A perfect link nobody asks proves nothing.
        r.dns_unknown = d.driver.resolver_unused();
    }
}

fn link_dns(d: &Shared, p: &tablet_core::config::Profile, device: &str, r: &mut Report) {
    let dns = match d.driver.link_dns(device) {
        Ok(dns) => dns,
        Err(e) => {
            if !p.dns.is_empty() || !p.zones.is_empty() {
                r.dns_unknown = Some(format!("{e:#}"));
            }
            return;
        }
    };
    r.dns_missing = dns.missing(&p.dns, &p.zones);
    let want_dr = p.desired_default_route();
    let dr_mismatch = p.apply_dns && want_dr.is_some() && dns.default_route != want_dr;
    let real_plan = dns.plan(p);
    let dr_only = real_plan.is_none() && dr_mismatch;
    let plan = real_plan.or_else(|| dr_mismatch.then(|| dns.with(&[], &[])));
    if let Some((servers, domains)) = plan {
        // Keep DefaultRoute-only refusals under a separate key so an older polkit
        // rule omitting set-default-route never blocks allowed DNS/zone changes.
        let dr_key = format!("dr-only:{}", p.name);
        // The next connection's tun0 is another link, and may be let.
        #[cfg(target_os = "linux")]
        let link = crate::driver::dbus::ifindex(device);
        #[cfg(not(target_os = "linux"))]
        let link: Option<i32> = None;
        let dr_attempt = format!("{device} {link:?} dr={want_dr:?}");
        let (key, attempt) = if dr_only {
            (dr_key.clone(), dr_attempt.clone())
        } else {
            (
                p.name.clone(),
                format!("{device} {link:?} {servers:?} {domains:?}"),
            )
        };
        let refused = d.lock().refused_dns.get(&key).cloned();
        match refused.filter(|(a, _)| *a == attempt) {
            Some((_, why)) => {
                if !dr_only {
                    r.dns_error = Some(why);
                }
            }
            None => match d.driver.set_link_dns(device, &servers, &domains, want_dr) {
                Ok(()) => {
                    r.dns_applied = true;
                    if let Ok(after) = d.driver.link_dns(device) {
                        r.dns_missing = after.missing(&p.dns, &p.zones);
                        if let Some(want) = want_dr
                            && after.default_route != Some(want)
                        {
                            let why =
                                "DefaultRoute could not be updated (check polkit rule)".into();
                            d.lock().refused_dns.insert(dr_key, (dr_attempt, why));
                        }
                        r.dns = Some(after);
                        return;
                    }
                }
                Err(e) => {
                    let why = format!("{e:#}");
                    d.lock().refused_dns.insert(key, (attempt, why.clone()));
                    if !dr_only {
                        r.dns_error = Some(why);
                    }
                }
            },
        }
    }
    r.dns = Some(dns);
}

/// Runs checks when they are due: a few seconds after a tunnel comes up,
/// every `checks.every` seconds while it is up, and sooner after one fails.
fn checker(d: Shared) {
    loop {
        let todo: Vec<String> = {
            let mut st = d.lock();
            loop {
                let now_i = Instant::now();
                let due: Vec<String> = st
                    .due
                    .iter()
                    .filter(|(_, t)| **t <= now_i)
                    .map(|(p, _)| p.clone())
                    .collect();
                if !due.is_empty() {
                    for p in &due {
                        st.due.remove(p);
                    }
                    break due;
                }
                let wait = st
                    .due
                    .values()
                    .map(|t| t.saturating_duration_since(now_i))
                    .min()
                    .unwrap_or(Duration::from_secs(3600));
                st =
                    d.cv.wait_timeout(st, wait)
                        .map(|(g, _)| g)
                        .unwrap_or_else(|e| e.into_inner().0);
            }
        };
        for p in todo {
            run_checks(&d, &p);
        }
    }
}

/// Runs the doctor and records what it found.
fn examine(d: &Shared) {
    let (cfg, look) = {
        let mut st = d.lock();
        (st.m.cfg.doctor.clone(), st.doctor_looks.begin())
    };
    let found = d.driver.examine(&cfg, now());
    let mut st = d.lock();
    if !st.doctor_looks.end(look) {
        return;
    }
    let effect = st.m.set_doctor(found);
    carry_out(d, &mut st, effect.into_iter().collect());
    refresh(d, &mut st);
}

/// Splits a configured command line into words (no shell).
pub(crate) fn words(cmd: &str) -> Vec<String> {
    tablet_core::config::expand_command(cmd)
        .split_whitespace()
        .map(String::from)
        .collect()
}

/// The command that starts a profile's session.
struct Launch {
    command: std::process::Command,
    ovpn: std::path::PathBuf,
    timeout: Duration,
}

/// Everything that can be known to stand in the way of a connect, before
/// anything is ended for it: openvpn3 is broken, or the profile's file is
/// missing.
fn preflight(d: &Shared, profile: &str) -> Result<Launch> {
    // A broken openvpn3 gets a fresh look first: it may have been rebuilt.
    if d.lock().m.doctor().broken() {
        examine(d);
        let st = d.lock();
        if st.m.doctor().broken() {
            return Err(anyhow!("{}; see `tablet doctor`", st.m.doctor().summary()));
        }
    }
    let cfg = d.lock().m.cfg.clone();
    let p = cfg
        .profile(profile)
        .ok_or_else(|| anyhow!("there is no profile `{profile}`"))?;
    let ovpn = p.ovpn_path();
    if !ovpn.exists() {
        return Err(anyhow!("{} does not exist", paths::tilde(&ovpn)));
    }
    Ok(Launch {
        command: d.driver.start_command(&cfg, &ovpn)?,
        ovpn,
        timeout: Duration::from_secs(cfg.openvpn3.start_timeout.max(10)),
    })
}

/// Stops a `session-start`: asked first, then killed.
fn stop_child(r: &Running) {
    #[cfg(unix)]
    {
        let mut c = lock(&r.child);
        if matches!(c.try_wait(), Ok(Some(_))) {
            return;
        }
        // SAFETY: a signal to a child that has not been waited for.
        unsafe {
            libc::kill(c.id() as libc::pid_t, libc::SIGINT);
        }
        drop(c);
        for _ in 0..15 {
            if matches!(lock(&r.child).try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let mut c = lock(&r.child);
    let _ = c.kill();
    let _ = c.wait();
}

/// Looks for what a cancelled start may still leave behind, until nothing
/// can turn up any more.
fn sweep(d: &Shared, profile: &str) {
    while !d.lock().m.settled(profile, mono()) {
        rescan(d);
        std::thread::sleep(Duration::from_millis(400));
    }
    rescan(d);
}

/// Ends what the profile has (for a reconnect) and starts a new session.
/// Nothing is ended before everything that could stop the new one has been
/// looked at, and only one start per profile runs at a time.
fn launch(d: &Shared, profile: &str, only_if_off: bool) -> Result<()> {
    let launch = match preflight(d, profile) {
        Ok(l) => l,
        Err(e) => {
            let mut st = d.lock();
            st.m.cannot_start(profile, format!("{e:#}"));
            refresh(d, &mut st);
            return Err(e);
        }
    };
    let (id, old, paths) = {
        let mut st = d.lock();
        if !st.m.known_at_all() {
            // It may be up: a second one beside it is the last thing to do.
            return Err(anyhow!(
                "openvpn3 has not answered yet, so there is no telling what is connected"
            ));
        }
        let paths = st.m.paths_of(profile);
        let id = match st.m.begin_start(profile, only_if_off, mono()) {
            Ok(id) => id,
            Err(Phase::Held) => return Err(anyhow!("{profile} is already connected")),
            Err(_) if st.m.cfg.profile(profile).is_none() => {
                return Err(anyhow!(no_profile(&st.m.cfg, profile)));
            }
            Err(_) => return Err(anyhow!("{profile} is already connecting")),
        };
        let old = st.children.remove(profile);
        refresh(d, &mut st);
        (id, old, paths)
    };
    let failed = |e: String| {
        let mut st = d.lock();
        st.m.start_failed(profile, id, e.clone());
        refresh(d, &mut st);
        anyhow!(e)
    };
    if let Some(r) = old {
        stop_child(&r);
    }
    sweep(d, profile);
    for p in &paths {
        if let Err(e) = d.driver.disconnect(p) {
            rescan(d);
            let mut st = d.lock();
            if st.m.paths_of(profile).contains(p) {
                // It goes on, so it is what there is to show.
                st.m.refused(profile);
                drop(st);
                return Err(failed(format!("{e:#}")));
            }
        }
    }
    // Let the old tunnel go, so the new one gets its routes.
    for _ in 0..15 {
        if !d
            .lock()
            .m
            .paths_of(profile)
            .iter()
            .any(|p| paths.contains(p))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
        rescan(d);
    }
    if !d.lock().m.starting(profile, id) {
        return Err(anyhow!("connecting {profile} was cancelled"));
    }
    spawn_start(d, profile, id, launch).map_err(|e| failed(format!("{e:#}")))
}

/// Takes a WireGuard link down and up again (for a reconnect), or up. The
/// profile is starting meanwhile, so a link that is gone in between is not a
/// tunnel that dropped, and one that will not come up says why.
#[cfg(target_os = "linux")]
fn launch_wg(d: &Shared, profile: &str, wg: &str, only_if_off: bool) -> Result<()> {
    use crate::driver::wireguard;
    let look = || {
        crate::daemon_net::refresh_network(d);
        rescan(d);
    };
    let id = {
        let mut st = d.lock();
        let id = match st.m.begin_start(profile, only_if_off, mono()) {
            Ok(id) => id,
            Err(Phase::Held) => return Err(anyhow!("{profile} is already connected")),
            Err(_) if st.m.cfg.profile(profile).is_none() => {
                return Err(anyhow!(no_profile(&st.m.cfg, profile)));
            }
            Err(_) => return Err(anyhow!("{profile} is already connecting")),
        };
        refresh(d, &mut st);
        id
    };
    // One at a time: the next connect waits until a cancelled one is taken
    // down again, or it would find the link there, and then lose it.
    static LAUNCH: Mutex<BTreeMap<String, Arc<Mutex<()>>>> = Mutex::new(BTreeMap::new());
    let launch = lock(&LAUNCH).entry(profile.into()).or_default().clone();
    let _turn = lock(&launch);
    let cancelled = || Err(anyhow!("connecting {profile} was cancelled"));
    let taken_back = |st: &mut State| {
        st.m.undone(profile);
        if !st.m.paths_of(profile).is_empty() {
            // It would not go, so it is what there is to show.
            st.m.refused(profile);
        }
        refresh(d, st);
        cancelled()
    };
    let had = {
        let st = d.lock();
        if st.m.cancelled(profile, id) && !st.m.undoing(profile) {
            // A newer connect went first: what there is, is that one's.
            return cancelled();
        }
        !st.m.paths_of(profile).is_empty()
    };
    if had {
        if let Err(e) = wireguard::down(wg) {
            log!("tablet: {profile}: taking the link down: {e:#}");
        }
        look();
    }
    {
        let mut st = d.lock();
        if st.m.cancelled(profile, id) {
            return taken_back(&mut st);
        }
        st.m.undone(profile);
    }
    let up = wireguard::up(wg);
    look();
    let mut st = d.lock();
    if st.m.cancelled(profile, id) {
        if up.is_ok() {
            drop(st);
            if let Err(e) = wireguard::down(wg) {
                log!("tablet: {profile}: taking down a cancelled connect: {e:#}");
            }
            look();
            st = d.lock();
        }
        return taken_back(&mut st);
    }
    let there = !st.m.paths_of(profile).is_empty();
    let failed = match up {
        Err(e) => Some(format!("{e:#}")),
        Ok(()) if !there => Some(format!("{wg} is not a WireGuard interface that is up")),
        Ok(()) => None,
    };
    if let Some(why) = failed {
        st.m.start_failed(profile, id, why.clone());
        if there {
            // It was up already and would not go, so it is what there is.
            st.m.refused(profile);
        }
        refresh(d, &mut st);
        return Err(anyhow!(why));
    }
    st.m.brought_up(profile, id);
    refresh(d, &mut st);
    Ok(())
}

/// Runs the driver's command for a profile (`openvpn3 session-start
/// --config <ovpn>`) on a helper thread. openvpn3 opens the web sign-in
/// page itself.
fn spawn_start(d: &Shared, profile: &str, id: u64, launch: Launch) -> Result<()> {
    let Launch {
        command: mut c,
        ovpn,
        timeout,
    } = launch;
    let program = c.get_program().to_string_lossy().into_owned();
    c.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    // openvpn3 opens the browser for the sign-in.
    c.envs(d.lock().desktop.clone());
    let servers = Arc::new(remotes(&ovpn));
    let mut child = c
        .spawn()
        .map_err(|e| anyhow!("cannot run {program}: {e}"))?;
    let last = Arc::new(Mutex::new(String::new()));
    // What openvpn3 starts (the browser for the sign-in) keeps these pipes
    // open long after the CLI is done, and is none of the log's business.
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for out in [
        child
            .stdout
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        child
            .stderr
            .take()
            .map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let (last, done, servers) = (last.clone(), done.clone(), servers.clone());
        let name = profile.to_string();
        std::thread::spawn(move || follow(out, &name, &servers, &last, &done));
    }
    let child = Arc::new(Mutex::new(child));
    let running = Running {
        id,
        child: child.clone(),
    };
    {
        let mut st = d.lock();
        if !st.m.starting(profile, id) {
            // Cancelled since the last look, by someone who found no child
            // to stop.
            drop(st);
            stop_child(&running);
            return Err(anyhow!("connecting {profile} was cancelled"));
        }
        st.children.insert(profile.to_string(), running);
    }
    log!(
        "tablet: {profile}: {program} session-start --config {}",
        ovpn.display()
    );
    let d2 = d.clone();
    let profile = profile.to_string();
    std::thread::spawn(move || {
        let started = Instant::now();
        // Look for the new session soon; signals may be late.
        let d3 = d2.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(800));
            rescan(&d3);
        });
        let status = loop {
            let polled = lock(&child).try_wait();
            match polled {
                Ok(Some(s)) => break Some(s),
                Ok(None) if started.elapsed() > timeout => {
                    stop_child(&Running {
                        id,
                        child: child.clone(),
                    });
                    break None;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(250)),
                Err(_) => break None,
            }
        };
        // Let the output threads finish their last line.
        std::thread::sleep(Duration::from_millis(100));
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        let said = lock(&last).clone();
        rescan(&d2);
        let mut st = d2.lock();
        if st.children.get(&profile).is_some_and(|r| r.id == id) {
            st.children.remove(&profile);
        }
        // A session that exists (the sign-in still waiting, say) speaks for
        // itself; only a start with nothing to show for it fails here.
        match status {
            Some(s) if s.success() => st.m.start_exited(&profile, id, mono()),
            Some(s) => {
                let why = if said.is_empty() {
                    format!("openvpn3 session-start exited with {s}")
                } else {
                    said
                };
                st.m.start_failed(&profile, id, why);
            }
            None => st.m.start_failed(
                &profile,
                id,
                "openvpn3 session-start did not finish in time".into(),
            ),
        }
        refresh(&d2, &mut st);
    });
    Ok(())
}

/// The servers an `.ovpn` file names.
fn remotes(ovpn: &std::path::Path) -> Vec<String> {
    use std::io::Read;
    let mut text = vec![];
    if let Ok(f) = std::fs::File::open(ovpn) {
        let _ = f.take(1024 * 1024).read_to_end(&mut text);
    }
    tablet_core::openvpn::remotes(&String::from_utf8_lossy(&text))
}

/// Reads a `session-start`'s output to its end (a pipe nobody reads would
/// kill it), and until it exits keeps its last line and logs it, without the
/// `servers` it is about.
fn follow(
    out: Box<dyn std::io::Read + Send>,
    profile: &str,
    servers: &[String],
    last: &Mutex<String>,
    done: &std::sync::atomic::AtomicBool,
) {
    use std::io::Read;
    let mut redactor = tablet_core::text::Redactor::default();
    let names: Vec<&str> = servers.iter().map(String::as_str).collect();
    let mut r = BufReader::new(out);
    loop {
        let mut line = vec![];
        match r
            .by_ref()
            .take(tablet_core::transport::LINE_MAX)
            .read_until(b'\n', &mut line)
        {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if done.load(std::sync::atomic::Ordering::Relaxed) {
            continue;
        }
        // Sign-in pages carry one-time tokens: never log them.
        let shown = redactor.line(&String::from_utf8_lossy(&line));
        let shown = tablet_core::text::hide_servers(&shown, &names);
        log!("tablet: {profile}: openvpn3: {shown}");
        let t = shown
            .trim()
            .trim_start_matches("** ERROR **")
            .trim()
            .to_string();
        if !t.is_empty() {
            *lock(last) = t;
        }
    }
}

/// The profile a request names, or the default one.
fn pick(st: &State, profile: Option<String>) -> Result<String> {
    match profile {
        Some(p) if st.m.cfg.profile(&p).is_some() => Ok(p),
        Some(p) => Err(anyhow!(no_profile(&st.m.cfg, &p))),
        None => {
            st.m.cfg
                .default_profile()
                .map(|p| p.name.clone())
                .ok_or_else(|| {
                    anyhow!(
                        "no profiles yet: add a [[profile]] to {}",
                        paths::tilde(&paths::config_file())
                    )
                })
        }
    }
}

/// Says which profiles there are to someone who named another.
pub(crate) fn no_profile(cfg: &Config, name: &str) -> String {
    let names: Vec<&str> = cfg.profiles.iter().map(|p| p.name.as_str()).collect();
    if names.is_empty() {
        format!(
            "there is no profile `{name}`; {} has none",
            paths::tilde(&paths::config_file())
        )
    } else {
        format!(
            "there is no profile `{name}`; there {} {}",
            if names.len() == 1 { "is" } else { "are" },
            names.join(", ")
        )
    }
}

fn connect(d: &Shared, profile: Option<String>) -> Result<String> {
    let name = pick(&d.lock(), profile)?;
    let (phase, wg) = {
        let st = d.lock();
        let wg =
            st.m.cfg
                .profile(&name)
                .map(|p| p.wg.clone())
                .unwrap_or_default();
        (st.m.phase(&name), wg)
    };
    if !wg.is_empty() {
        match phase {
            Phase::Held => return Ok(format!("{name} is already connected")),
            Phase::Starting => return Ok(format!("{name} is already connecting")),
            Phase::Stale | Phase::Failed | Phase::Dropped => return reconnect(d, Some(name)),
            _ => {}
        }
        #[cfg(target_os = "linux")]
        {
            launch_wg(d, &name, &wg, true)?;
            return Ok(format!("connecting {name}"));
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(anyhow!("WireGuard control is Linux only"));
        }
    }
    match phase {
        Phase::Held => return Ok(format!("{name} is already connected")),
        Phase::Starting | Phase::SignIn | Phase::Reconnecting => {
            return Ok(format!("{name} is already connecting"));
        }
        Phase::Stale | Phase::Failed | Phase::Dropped => return reconnect(d, Some(name)),
        Phase::Off => {}
    }
    launch(d, &name, true)?;
    Ok(format!("connecting {name}"))
}

/// What a disconnect ends.
enum Ending {
    Profile(String),
    /// One session, by path (one no profile claims).
    Session(String),
    Everything,
}

fn disconnect(d: &Shared, what: Ending) -> Result<String> {
    let mut children = vec![];
    let mut cancelled = vec![];
    let mut ended: Vec<String> = vec![];
    let mut by_profile: Vec<(String, Vec<String>)> = vec![];
    let mut asked: Option<String> = None;
    let mut others = vec![];
    {
        let mut st = d.lock();
        let names = match &what {
            Ending::Profile(p) => {
                let name = pick(&st, Some(p.clone()))?;
                asked = Some(name.clone());
                vec![name]
            }
            Ending::Everything => st.m.cfg.profiles.iter().map(|p| p.name.clone()).collect(),
            Ending::Session(path) => {
                let Some(o) = st.m.snap.others.iter().find(|o| &o.path == path) else {
                    return Err(anyhow!("that session is gone"));
                };
                others.push((o.path.clone(), short_config(&o.config_name)));
                vec![]
            }
        };
        if matches!(what, Ending::Everything) {
            others.extend(
                st.m.snap
                    .others
                    .iter()
                    .map(|o| (o.path.clone(), short_config(&o.config_name))),
            );
        }
        for n in names {
            let mut paths = st.m.paths_of(&n);
            let was_starting = st.m.stopping(&n, mono());
            if st.m.undoing(&n) {
                // `launch_wg` takes down what it was at, once `wg-quick` is
                // done with it.
                paths.retain(|p| !p.starts_with("wg:"));
            }
            children.extend(st.children.remove(&n));
            if was_starting {
                cancelled.push(n.clone());
            } else if !paths.is_empty() {
                ended.push(n.clone());
            }
            by_profile.push((n, paths));
        }
        refresh(d, &mut st);
    }
    for c in &children {
        stop_child(c);
    }
    let mut errors = vec![];
    for (name, paths) in &by_profile {
        for p in paths {
            let res = if p.starts_with("wg:") {
                #[cfg(target_os = "linux")]
                {
                    let spec = {
                        let st = d.lock();
                        st.m.cfg
                            .profile(name)
                            .filter(|pr| pr.is_wg())
                            .map(|pr| pr.wg.clone())
                    };
                    let target = spec.as_deref().unwrap_or(p);
                    let r = crate::driver::wireguard::down(target);
                    // Also when it failed: the link may be gone already.
                    crate::daemon_net::refresh_network(d);
                    r
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Err(anyhow!("WireGuard control is Linux only"))
                }
            } else {
                d.driver.disconnect(p)
            };
            if let Err(e) = res {
                errors.push((Some(name.clone()), p.clone(), format!("{e:#}")));
            }
        }
    }
    for (path, label) in others {
        match d.driver.disconnect(&path) {
            Ok(()) => ended.push(label),
            Err(e) => errors.push((None, path, format!("{e:#}"))),
        }
    }
    rescan(d);
    // A session that went away by itself meanwhile is not a refusal.
    errors.retain(|(name, path, _)| {
        let mut st = d.lock();
        let there = st.m.known(path);
        if there && let Some(n) = name {
            st.m.refused(n);
            refresh(d, &mut st);
        }
        there
    });
    for n in cancelled.clone() {
        let d = d.clone();
        std::thread::spawn(move || sweep(&d, &n));
    }
    if !errors.is_empty() {
        let said: Vec<String> = errors.into_iter().map(|(_, _, e)| e).collect();
        return Err(anyhow!(said.join("; ")));
    }
    let mut said = vec![];
    if !cancelled.is_empty() {
        said.push(format!("cancelled connecting {}", cancelled.join(", ")));
    }
    if !ended.is_empty() {
        said.push(format!("disconnected {}", ended.join(", ")));
    }
    Ok(match (said.is_empty(), asked) {
        (false, _) => said.join("; "),
        (true, Some(n)) => format!("{n} had no session"),
        (true, None) => "nothing was connected".into(),
    })
}

/// A session's config by its last part: `other.ovpn`.
fn short_config(config: &str) -> String {
    config.rsplit('/').next().unwrap_or(config).to_string()
}

fn reconnect(d: &Shared, profile: Option<String>) -> Result<String> {
    let (name, wg) = {
        let st = d.lock();
        let name = pick(&st, profile)?;
        let wg =
            st.m.cfg
                .profile(&name)
                .filter(|p| p.is_wg())
                .map(|p| p.wg.clone());
        (name, wg)
    };
    if let Some(wg) = wg {
        #[cfg(target_os = "linux")]
        {
            launch_wg(d, &name, &wg, false)?;
            return Ok(format!("reconnecting {name}"));
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = wg;
            return Err(anyhow!("WireGuard control is Linux only"));
        }
    }
    launch(d, &name, false)?;
    Ok(format!("reconnecting {name}"))
}

fn ack(d: &Shared, profile: Option<String>) -> Result<String> {
    let named = profile.is_some();
    let names: Vec<String> = {
        let st = d.lock();
        match profile {
            Some(p) => vec![pick(&st, Some(p))?],
            None => {
                st.m.snap
                    .profiles
                    .iter()
                    .filter(|p| matches!(p.phase, Phase::Failed | Phase::Dropped))
                    .map(|p| p.name.clone())
                    .collect()
            }
        }
    };
    let mut done = vec![];
    for n in &names {
        let dead = {
            let mut st = d.lock();
            let Some(dead) = st.m.ack(n, mono()) else {
                if named {
                    return Err(anyhow!(
                        "{n} is {}; there is nothing to dismiss",
                        st.m.phase(n).label()
                    ));
                }
                continue;
            };
            refresh(d, &mut st);
            dead
        };
        done.push(n.clone());
        // A failed session that lingers is cleared away.
        for p in &dead {
            if let Err(e) = d.driver.disconnect(p) {
                log!("tablet: {n}: ending a dead session: {e:#}");
                d.lock().m.refused(n);
            }
        }
    }
    rescan(d);
    Ok(if done.is_empty() {
        "nothing to dismiss".into()
    } else {
        format!("dismissed {}", done.join(", "))
    })
}

/// Runs a command detached on the desktop, with its URL or command as the
/// last argument.
pub(crate) fn open_with(d: &Shared, opener: &str, arg: &str) -> Result<()> {
    let w = words(opener);
    let (program, args) = w.split_first().ok_or_else(|| anyhow!("no opener set"))?;
    let mut c = std::process::Command::new(program);
    c.args(args)
        .arg(arg)
        .envs(d.lock().desktop.clone())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut child = c
        .spawn()
        .map_err(|e| anyhow!("cannot run {program}: {e}"))?;
    std::thread::spawn(move || child.wait());
    Ok(())
}

fn open_signin(d: &Shared, profile: Option<String>) -> Result<String> {
    let (name, url, opener) = {
        let st = d.lock();
        let Some((name, url)) = st.m.signin_url(profile.as_deref()) else {
            return Err(anyhow!("no sign-in page is waiting"));
        };
        (name, url, st.m.cfg.openvpn3.opener.clone())
    };
    open_with(d, &opener, &url)?;
    Ok(format!("opened {name}'s sign-in page"))
}

fn answer(d: &Shared, id: u64, yes: bool) -> Result<String> {
    if yes {
        let Some(p) = d.lock().m.accept(id, mono()) else {
            return Err(anyhow!("that request is no longer waiting"));
        };
        let r = connect(d, Some(p));
        let mut st = d.lock();
        if let Err(e) = &r {
            settle(d, &mut st, id, Err(format!("{e:#}")));
        }
        refresh(d, &mut st);
        r
    } else {
        let mut st = d.lock();
        if !settle(d, &mut st, id, Err("you said Not now".into())) {
            return Err(anyhow!("that request is no longer waiting"));
        }
        refresh(d, &mut st);
        Ok("declined".into())
    }
}

/// Settles a request that waits. False when there is none.
fn settle(d: &Shared, st: &mut State, id: u64, r: Result<(), String>) -> bool {
    let waiting = st.m.drop_ask(id);
    if waiting {
        st.resolved.insert(id, r);
        d.cv.notify_all();
    }
    waiting
}

/// An agent's request: waits until it settles, times out, or the agent is
/// gone.
fn ask(d: &Shared, a: Ask, timeout: Duration, client: &Stream) -> Reply {
    let profile = a.profile.clone();
    let id = {
        let mut st = d.lock();
        if st.m.cfg.profile(&profile).is_none() {
            return Reply::err(no_profile(&st.m.cfg, &profile));
        }
        if st.m.snap.profile(&profile).is_some_and(|v| v.usable) {
            return Reply::said(format!("{profile} is connected"));
        }
        let id = match st.m.ask(a) {
            Ok(id) => id,
            Err(e) => return Reply::err(e),
        };
        refresh(d, &mut st);
        id
    };
    let deadline = Instant::now() + timeout;
    let mut st = d.lock();
    loop {
        if let Some(r) = st.resolved.remove(&id) {
            return match r {
                Ok(()) => Reply::said(format!("{profile} is connected")),
                Err(e) => Reply::err(e),
            };
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let gone = tablet_core::transport::hung_up(client);
        if left.is_zero() || gone {
            st.m.drop_ask(id);
            refresh(d, &mut st);
            return Reply::err(if gone {
                "the agent stopped waiting".into()
            } else {
                format!(
                    "nobody answered in {}",
                    tablet_core::text::span(timeout.as_secs_f64())
                )
            });
        }
        st =
            d.cv.wait_timeout(st, left.min(Duration::from_secs(1)))
                .map(|(g, _)| g)
                .unwrap_or_else(|e| e.into_inner().0);
    }
}

/// Opens the terminal on openvpn3's own questions: a username and password,
/// a one-time code or a smart card, which openvpn3 asks for and Tablet never
/// sees.
fn sign_in_by_hand(d: &Shared) -> Result<String> {
    let cfg = d.lock().m.cfg.clone();
    let openvpn3 = &cfg.openvpn3.command;
    if cfg.doctor.terminal.trim().is_empty() {
        return Err(anyhow!(
            "run `{openvpn3} session-auth` in a terminal (or set doctor.terminal)"
        ));
    }
    open_with(
        d,
        &cfg.doctor.terminal,
        &format!(
            "{openvpn3} session-auth && printf 'Auth request ID: ' && read -r id && {openvpn3} session-auth --auth-req \"$id\""
        ),
    )?;
    Ok("openvpn3 is asking in the terminal".into())
}

/// Runs `doctor.repair`, in `doctor.terminal` when one is set, then looks
/// again.
fn repair(d: &Shared) -> Result<String> {
    let cfg = d.lock().m.cfg.doctor.clone();
    let cmd = cfg.repair.trim().to_string();
    if cmd.is_empty() {
        return Err(anyhow!(
            "doctor.repair is not set; rebuild or reinstall openvpn3 by hand"
        ));
    }
    let mut c = if cfg.terminal.trim().is_empty() {
        let mut c = std::process::Command::new("sh");
        c.arg("-c").arg(&cmd);
        c
    } else {
        let w = words(&cfg.terminal);
        let (program, args) = w
            .split_first()
            .ok_or_else(|| anyhow!("doctor.terminal is empty"))?;
        let mut c = std::process::Command::new(program);
        c.args(args).arg(&cmd);
        c
    };
    c.stdin(std::process::Stdio::null())
        .envs(d.lock().desktop.clone());
    if let Ok(f) = paths::open_log(&paths::daemon_log())
        && let Ok(f2) = f.try_clone()
    {
        c.stdout(f).stderr(f2);
    }
    let mut child = c
        .spawn()
        .map_err(|e| anyhow!("cannot run the repair: {e}"))?;
    log!("tablet: repairing openvpn3: {cmd}");
    let d = d.clone();
    std::thread::spawn(move || {
        let s = child.wait();
        log!("tablet: repair finished: {s:?}");
        examine(&d);
    });
    Ok(format!("running {cmd}"))
}

/// Starts `tablet-board`, preferring the one installed next to `tablet`.
fn spawn_board(d: &Shared, desktop: BTreeMap<String, String>) {
    let local = paths::exe()
        .as_ref()
        .and_then(|e| e.parent())
        .map(|dir| dir.join("tablet-board"))
        .filter(|p| p.exists());
    let bin = local
        .map(|p| p.into_os_string())
        .unwrap_or_else(|| "tablet-board".into());
    let mut cmd = std::process::Command::new(&bin);
    cmd.stdin(std::process::Stdio::null()).envs(desktop);
    crate::cli::detach(&mut cmd);
    if let Ok(f) = paths::open_log(&paths::board_log())
        && let Ok(f2) = f.try_clone()
    {
        cmd.stdout(f).stderr(f2);
    }
    match cmd.spawn() {
        Ok(child) => {
            let mut st = d.lock();
            reap_children(&mut st);
            st.reap.push(child);
        }
        Err(e) => log!("tablet: cannot start {}: {e}", bin.to_string_lossy()),
    }
}

fn to_board(d: &Shared, ev: Event) {
    let desktop = {
        let mut st = d.lock();
        if matches!(ev, Event::Toggle { .. } | Event::Show { .. }) && !st.boards.is_empty() {
            push_snapshot(&mut st, true);
        }
        let sent = broadcast(&mut st.boards, &event_line(&ev));
        sync_board_presence(&mut st);
        if sent > 0 {
            return;
        }
        let show = match ev {
            Event::Toggle { anchor, tab } | Event::Show { anchor, tab } => {
                Event::Show { anchor, tab }
            }
            other => other,
        };
        if matches!(show, Event::Hide) {
            return;
        }
        st.pending = Some(show);
        if !st
            .board_started
            .is_none_or(|t| t.elapsed() > Duration::from_secs(5))
        {
            return;
        }
        st.board_started = Some(Instant::now());
        st.desktop.clone()
    };
    let d = d.clone();
    std::thread::spawn(move || spawn_board(&d, desktop));
}

fn snapshot_reply(d: &Shared) -> Reply {
    let mut snap = d.lock().m.snap.clone();
    snap.now = now();
    Reply {
        snapshot: Some(Box::new(snap)),
        ..Reply::ok()
    }
}

fn result(r: Result<String>) -> Reply {
    match r {
        Ok(m) => Reply::said(m),
        Err(e) => Reply::err(format!("{e:#}")),
    }
}

fn handle(d: Shared, stream: Stream, guard: Guard) {
    let Ok(read_half) = stream.try_clone() else {
        return;
    };
    let mut writer = stream;
    let mut reader = BufReader::new(read_half);
    if !guard.admits(&mut reader) {
        return;
    }
    while let Ok(Some(line)) = tablet_core::transport::read_line(&mut reader) {
        if line.trim().is_empty() {
            continue;
        }
        let req: Request = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_line(
                    &mut writer,
                    &serde_json::to_string(&Reply::err(format!("bad request: {e}")))
                        .unwrap_or_default(),
                );
                continue;
            }
        };
        let reply = match req {
            Request::Ping => {
                if d.healthy() {
                    Reply {
                        version: Some(env!("CARGO_PKG_VERSION").into()),
                        stale: paths::exe_replaced(),
                        ..Reply::ok()
                    }
                } else {
                    Reply::err("daemon state is stalled")
                }
            }
            Request::Quit => {
                let _ = send_line(
                    &mut writer,
                    &serde_json::to_string(&Reply::ok()).unwrap_or_default(),
                );
                retire(&mut d.lock());
            }
            Request::Snapshot => snapshot_reply(&d),
            Request::Subscribe { kind } => {
                let _ = writer.set_write_timeout(Some(Duration::from_secs(2)));
                let mut st = d.lock();
                match kind {
                    SubKind::Board => {
                        let sub = Sub::new(writer);
                        let mut snap = st.m.snap.clone();
                        snap.now = now();
                        let mut ok = sub.send(&event_line(&Event::Snapshot {
                            snapshot: Box::new(snap),
                        }));
                        if let Some(p) = st.pending.take() {
                            ok &= sub.send(&event_line(&p));
                        }
                        if ok {
                            st.boards.push(sub);
                        }
                    }
                    SubKind::Bar => {
                        let sub = Sub::new(writer);
                        let line = st.m.bar_line().to_string();
                        if line.is_empty() || sub.send(&line) {
                            st.bars.push(sub);
                        }
                    }
                }
                return;
            }
            Request::Toggle { anchor, tab } => {
                to_board(&d, Event::Toggle { anchor, tab });
                Reply::ok()
            }
            Request::Show { anchor, tab } => {
                to_board(&d, Event::Show { anchor, tab });
                Reply::ok()
            }
            Request::Hide => {
                let mut st = d.lock();
                st.pending = None;
                st.board_visible = false;
                st.last_board_snap = None;
                if !st.boards.is_empty() {
                    broadcast(&mut st.boards, &event_line(&Event::Hide));
                    sync_board_presence(&mut st);
                }
                Reply::ok()
            }
            Request::BoardVisible { visible } => {
                let mut st = d.lock();
                st.board_visible = visible && !st.boards.is_empty();
                if st.board_visible {
                    push_snapshot(&mut st, true);
                } else {
                    st.last_board_snap = None;
                }
                Reply::ok()
            }
            Request::Desktop { vars } => {
                d.lock().desktop = tablet_core::protocol::desktop_vars(vars);
                Reply::ok()
            }
            Request::Connect { profile } => result(connect(&d, profile)),
            Request::Disconnect { profile, session } => result(disconnect(
                &d,
                match (profile, session) {
                    (Some(p), _) => Ending::Profile(p),
                    (None, Some(path)) => Ending::Session(path),
                    (None, None) => Ending::Everything,
                },
            )),
            Request::Reconnect { profile } => result(reconnect(&d, profile)),
            Request::Ack { profile } => result(ack(&d, profile)),
            Request::OpenSignIn { profile } => result(open_signin(&d, profile)),
            Request::Check { profile } => {
                let known = match &profile {
                    Some(p) => pick(&d.lock(), Some(p.clone())).map(|_| ()),
                    None => Ok(()),
                };
                if let Err(e) = known {
                    let reply = serde_json::to_string(&result(Err(e))).unwrap_or_default();
                    if !send_line(&mut writer, &reply) {
                        return;
                    }
                    continue;
                }
                rescan(&d);
                let names: Vec<String> = {
                    let st = d.lock();
                    match &profile {
                        Some(p) => vec![p.clone()],
                        None => {
                            st.m.snap
                                .profiles
                                .iter()
                                .filter(|p| p.phase.up())
                                .map(|p| p.name.clone())
                                .collect()
                        }
                    }
                };
                let handles: Vec<_> = names
                    .into_iter()
                    .map(|n| {
                        let d = d.clone();
                        std::thread::spawn(move || run_checks(&d, &n))
                    })
                    .collect();
                for h in handles {
                    let _ = h.join();
                }
                snapshot_reply(&d)
            }
            Request::Ask {
                profile,
                reason,
                command,
                cwd,
                requester,
                timeout,
            } => ask(
                &d,
                Ask {
                    profile,
                    reason,
                    command,
                    cwd,
                    requester,
                    at: now(),
                    ..Default::default()
                },
                Duration::from_secs(timeout.clamp(1, 3600)),
                &writer,
            ),
            Request::Answer { id, connect } => result(answer(&d, id, connect)),
            Request::Doctor => {
                examine(&d);
                crate::daemon_net::refresh_network(&d);
                snapshot_reply(&d)
            }
            Request::SignInByHand => result(sign_in_by_hand(&d)),
            Request::Repair => result(repair(&d)),
            Request::WifiPower { enabled } => result(crate::daemon_net::wifi_power(&d, enabled)),
            Request::WifiScan => {
                if let Err(e) = crate::daemon_net::wifi_scan(&d) {
                    Reply::err(format!("{e:#}"))
                } else {
                    snapshot_reply(&d)
                }
            }
            Request::WifiConnect {
                ssid,
                passphrase,
                security,
                hidden,
                auto_connect,
            } => result(crate::daemon_net::wifi_connect(
                &d,
                ssid,
                passphrase,
                security,
                hidden,
                auto_connect,
            )),
            Request::WifiDisconnect => result(crate::daemon_net::wifi_disconnect(&d)),
            Request::WifiForget { ssid } => result(crate::daemon_net::wifi_forget(&d, ssid)),
            Request::WifiAutoConnect { ssid, enabled } => {
                result(crate::daemon_net::wifi_auto_connect(&d, ssid, enabled))
            }
            Request::LinkRenew { device } => result(crate::daemon_net::link_renew(&d, device)),
            Request::LinkReconfigure { device } => {
                result(crate::daemon_net::link_reconfigure(&d, device))
            }
            Request::OpenPortal => result(crate::daemon_net::open_portal(&d)),
            Request::CheckNetwork => {
                crate::daemon_net::refresh_network(&d);
                crate::daemon_net::run_lan_check(&d);
                snapshot_reply(&d)
            }
            Request::Why { target } => {
                let trace = crate::daemon_net::why_trace(&d, &target);
                Reply {
                    ok: true,
                    trace: Some(Box::new(trace)),
                    ..Default::default()
                }
            }
            Request::RevealEgress => match crate::daemon_net::reveal_egress(&d) {
                Ok(ip) => Reply {
                    ok: true,
                    egress_ip: Some(ip),
                    ..Default::default()
                },
                Err(e) => Reply::err(format!("{e:#}")),
            },
        };
        if !send_line(
            &mut writer,
            &serde_json::to_string(&reply).unwrap_or_default(),
        ) {
            return;
        }
    }
}

/// Takes in a config that changed. One that cannot be used leaves the last
/// one that could in place.
fn reload_config(d: &Shared) {
    let mut read = Config::read();
    if matches!(read, Ok(None)) {
        // An editor that saves by moving the old file away puts the new one
        // there in a moment.
        std::thread::sleep(Duration::from_millis(400));
        read = Config::read();
    }
    let cfg = match read {
        Ok(c) => c.unwrap_or_default(),
        Err(e) => {
            log!("tablet: {e}");
            let mut st = d.lock();
            st.m.config_broken(e);
            refresh(d, &mut st);
            return;
        }
    };
    let names = d.lock().m.config_names();
    let claims = names
        .into_iter()
        .map(|n| {
            let claim = cfg.claim(&n);
            (n, claim)
        })
        .collect();
    let mut st = d.lock();
    let network = st.m.cfg.network != cfg.network;
    let lan = network || st.m.cfg.checks != cfg.checks;
    if !st.m.reload(cfg, &claims) {
        return;
    }
    refresh(d, &mut st);
    log!("tablet: reread the config");
    // What is up is checked as the new config says.
    let up: Vec<String> =
        st.m.snap
            .profiles
            .iter()
            .filter(|p| p.phase.up())
            .map(|p| p.name.clone())
            .collect();
    for p in up {
        st.due.insert(p, Instant::now());
    }
    d.cv.notify_all();
    drop(st);
    if network {
        crate::daemon_net::refresh_soon(d);
    }
    if lan {
        // It also learns from this how long to wait for the next one.
        d.net.trigger_lan_check();
    }
    d.mark(|q| q.all = true);
}

pub fn run() -> Result<i32> {
    let listener = match Listener::bind() {
        Ok(l) => l,
        Err(e) if e.is::<tablet_core::transport::AlreadyRunning>() => {
            log!("tablet: {e}");
            return Ok(tablet_core::transport::ALREADY_RUNNING);
        }
        Err(e) => return Err(e),
    };
    let driver = driver::open()?;
    let (cfg, cfg_error) = Config::load();
    if let Some(e) = &cfg_error {
        log!("tablet: {e}");
    }
    let (keep, kept) = std::sync::mpsc::channel();
    std::thread::spawn(move || keeper(kept));
    let d: Shared = Arc::new(Daemon {
        keep,
        state: Mutex::new(State {
            m: Model::new(cfg, cfg_error, load_history(), load_red()),
            boards: vec![],
            bars: vec![],
            board_visible: false,
            last_board_snap: None,
            pending: None,
            board_started: None,
            reap: vec![],
            due: HashMap::new(),
            resolved: HashMap::new(),
            refused_dns: HashMap::new(),
            children: HashMap::new(),
            checking: HashMap::new(),
            checks: 0,
            desktop: BTreeMap::new(),
            portal_url: None,
            lan_looks: Looks::default(),
            doctor_looks: Looks::default(),
        }),
        cv: Condvar::new(),
        driver,
        net: crate::daemon_net::NetHub::new(),
        dirty: Mutex::default(),
        dirty_cv: Condvar::new(),
        socket: tablet_core::transport::socket_id(),
        started: Instant::now(),
        heartbeat_ms: std::sync::atomic::AtomicU64::new(0),
    });
    // Watch first, then scan, so nothing that changes in between is lost.
    {
        let d2 = d.clone();
        d.driver.watch(Arc::new(move |sig| on_signal(&d2, sig)));
    }
    d.net.start_details(d.clone());
    // Initial network snapshot bounded like openvpn3's scan so a hung D-Bus service cannot stall startup.
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let d2 = d.clone();
        std::thread::spawn(move || {
            crate::daemon_net::refresh_network(&d2);
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(Duration::from_secs(1));
    }
    d.net.start_watcher(d.clone());
    {
        let d2 = d.clone();
        std::thread::Builder::new()
            .name("lan-check".into())
            .spawn(move || {
                crate::daemon_net::run_lan_check(&d2);
                loop {
                    let every = d2.lock().m.cfg.checks.every;
                    let wait = if every == 0 { 3600 } else { every.max(15) };
                    let woken = d2.net.wait_lan_check(Duration::from_secs(wait));
                    if woken {
                        crate::daemon_net::run_lan_check(&d2);
                    } else if every > 0 {
                        crate::daemon_net::refresh_network(&d2);
                        crate::daemon_net::run_lan_check(&d2);
                    }
                }
            })
            .ok();
    }
    // An openvpn3 that hangs must not keep anybody waiting for the daemon.
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let d2 = d.clone();
        std::thread::spawn(move || {
            rescan(&d2);
            let _ = tx.send(());
        });
        if rx.recv_timeout(Duration::from_secs(1)).is_err() {
            refresh(&d, &mut d.lock());
        }
    }
    for (name, f) in [
        ("watcher", watcher as fn(Shared)),
        ("reader", reader),
        ("checker", checker),
    ] {
        let d = d.clone();
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || f(d))?;
    }
    {
        let d = d.clone();
        std::thread::spawn(move || {
            crate::watch::watch_file(&paths::config_file(), || reload_config(&d));
            log!("tablet: cannot watch the config; restart to pick up changes");
        });
    }
    log!(
        "tablet: listening on {}",
        tablet_core::transport::endpoint().display()
    );
    loop {
        match listener.accept() {
            Ok(stream) => {
                let d = d.clone();
                let guard = listener.guard();
                std::thread::spawn(move || handle(d, stream, guard));
            }
            Err(e) => {
                log!("tablet: accept failed: {e}");
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Stream, Stream) {
        let (a, b) = tablet_core::transport::pair().unwrap();
        a.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
        (a, b)
    }

    #[test]
    fn subscribers_get_lines_in_order() {
        let (a, b) = pair();
        let mut subs = vec![Sub::new(a)];
        assert_eq!(broadcast(&mut subs, "one"), 1);
        assert_eq!(broadcast(&mut subs, "two"), 1);
        subs.pop().unwrap().finish();
        let lines: Vec<String> = BufReader::new(b).lines().map(|l| l.unwrap()).collect();
        assert_eq!(lines, vec!["one", "two"]);
    }

    #[test]
    fn a_stuck_subscriber_never_blocks_a_broadcast() {
        let (a, unread) = pair();
        let mut subs = vec![Sub::new(a)];
        let big = "x".repeat(64 * 1024);
        let start = Instant::now();
        for _ in 0..(SUB_QUEUE + 40) {
            broadcast(&mut subs, &big);
        }
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(subs.is_empty());
        drop(unread);
    }

    #[test]
    fn command_words() {
        assert_eq!(words("openvpn3"), vec!["openvpn3"]);
        assert_eq!(
            words(" kitty --hold sh -c "),
            vec!["kitty", "--hold", "sh", "-c"]
        );
        assert!(words("~/bin/x").first().unwrap().ends_with("/bin/x"));
    }

    fn empty_state() -> State {
        State {
            m: Model::default(),
            boards: vec![],
            bars: vec![],
            board_visible: false,
            last_board_snap: None,
            pending: None,
            board_started: None,
            reap: vec![],
            due: HashMap::new(),
            resolved: HashMap::new(),
            refused_dns: HashMap::new(),
            children: HashMap::new(),
            checking: HashMap::new(),
            checks: 0,
            desktop: BTreeMap::new(),
            portal_url: None,
            lan_looks: Looks::default(),
            doctor_looks: Looks::default(),
        }
    }

    #[test]
    fn board_visible_gates_and_deduplicates_snapshots() {
        let (a, b) = pair();
        b.set_read_timeout(Some(Duration::from_millis(80))).unwrap();
        let mut reader = BufReader::new(b);
        let mut st = empty_state();
        st.boards.push(Sub::new(a));
        st.m.snap.now = 10.0;
        st.m.snap.word = "off".into();

        // Hidden: regular refresh push is suppressed.
        push_snapshot(&mut st, false);
        let mut line = String::new();
        assert!(reader.read_line(&mut line).is_err());

        // Forced push (Show/Toggle/BoardVisible { visible: true }) sends even while hidden,
        // and stamps a fresh `now` instead of the cached idle snapshot's timestamp.
        push_snapshot(&mut st, true);
        line.clear();
        reader.read_line(&mut line).unwrap();
        let ev: Event = serde_json::from_str(&line).unwrap();
        match ev {
            Event::Snapshot { snapshot } => {
                assert_eq!(snapshot.word, "off");
                assert!(snapshot.now > 1000.0);
            }
            other => panic!("expected snapshot, got {other:?}"),
        }

        // Visible with only `now` advancing: suppressed.
        st.board_visible = true;
        st.m.snap.now = 20.0;
        push_snapshot(&mut st, false);
        line.clear();
        assert!(reader.read_line(&mut line).is_err());

        // Visible with a semantic change: sent.
        st.m.snap.word = "held".into();
        push_snapshot(&mut st, false);
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains(r#""word":"held""#));

        // Disconnecting all boards clears visibility and cached snapshot.
        drop(reader);
        for s in st.boards.drain(..) {
            s.finish();
        }
        sync_board_presence(&mut st);
        assert!(!st.board_visible);
        assert!(st.last_board_snap.is_none());
    }
}
