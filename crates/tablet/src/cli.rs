//! Command-line entry points.

use anyhow::{Result, anyhow};
use std::io::Write;
use std::time::Duration;
use tablet_core::config::Config;
use tablet_core::model::{Phase, ProfileView, Snapshot};
use tablet_core::protocol::Request;
use tablet_core::route::{self, Route};
use tablet_core::text::{ago, bytes, span, when};
use tablet_core::{now, paths};

/// The exit status for "the VPN is the problem": a profile is down, stale
/// or declined (EX_TEMPFAIL, as `tablet daemon` uses for "already
/// running").
pub const VPN_DOWN: i32 = 75;

const HELP: &str = "\
tablet: the unified network and VPN lamp for waybar and Gantry

Usage:
  tablet connect [profile] [--wait]
                                    start a session (no profile: the default one;
                                    --wait: until it works, exit 75 if it fails)
  tablet disconnect [profile|--all]  end a profile's session, or every session
  tablet reconnect [profile] [--wait]
                                    end the session and start a new one
  tablet ack [profile]              dismiss a dropped or failed profile
  tablet signin [profile]           open the waiting sign-in page again
  tablet check [profile]            check now: probes, DNS and traffic (exit 75
                                    when a tunnel does not work)
  tablet why <host|url> [--json]    6-stage trace: zone, DNS, addr, route, probe,
                                    verdict (exit 75 when network/VPN is at fault)
  tablet map [--json]               show interfaces, routes and split DNS scopes
  tablet wifi [scan|connect <ssid>|disconnect|forget <ssid>|on|off]
                                    manage Wi-Fi radio and networks
  tablet portal                     open the waiting captive portal sign-in page
  tablet need [profile] [--reason <text>] [--timeout <secs>] -- <command>...
                                    run a command once the profile is
                                    connected, asking you on the bar first
                                    (exit 75 when it is not)
  tablet status [--json]            every profile, link, Wi-Fi and session
  tablet history [--count <n>] [--json]
                                    what happened, newest first
  tablet doctor [--repair] [--json]
                                    check openvpn3, backends, DNS, polkit and bar
  tablet toggle [--tab <name>] [--center]
                                    open or close the drawer from the clicked icon
                                    (tab: now, wifi, map, checks, doctor, history)
  tablet show [--tab <name>] [--center]
                                    open the drawer
  tablet hide                       close the drawer
  tablet help [command]             this, or one command's part of it
  tablet bar                        the waybar module (prints JSON lines)
  tablet daemon                     run the daemon in the foreground
  tablet restart [--force]          restart the daemon and the drawer (with
                                    --force, one that does not answer)
  tablet --version

Config: ~/.config/tablet/config.toml
";

/// The exit status of a command line that makes no sense (nothing ran).
pub const USAGE: i32 = 2;

/// What a command takes.
struct Spec {
    /// The command and its other spellings.
    names: &'static [&'static str],
    /// How many arguments that are not flags it takes at most.
    takes: usize,
    /// Flags without a value.
    flags: &'static [&'static str],
    /// Flags with one.
    valued: &'static [&'static str],
}

const fn spec(names: &'static [&'static str], takes: usize) -> Spec {
    Spec {
        names,
        takes,
        flags: &[],
        valued: &[],
    }
}

const fn with_flags(mut s: Spec, flags: &'static [&'static str]) -> Spec {
    s.flags = flags;
    s
}

const fn with_valued(mut s: Spec, valued: &'static [&'static str]) -> Spec {
    s.valued = valued;
    s
}

/// Every command but `need`, whose arguments end at `--` ([`parse_need`]).
const SPECS: &[Spec] = &[
    spec(&["daemon"], 0),
    with_flags(spec(&["restart"], 0), &["--force"]),
    spec(&["bar"], 0),
    // `flip` was the lamp's click until it acted on its own; a bar that
    // still runs it opens the drawer.
    with_valued(
        with_flags(spec(&["toggle", "flip"], 0), &["--center"]),
        &["--tab"],
    ),
    with_valued(with_flags(spec(&["show"], 0), &["--center"]), &["--tab"]),
    spec(&["hide"], 0),
    with_flags(spec(&["connect", "up"], 1), &["--wait"]),
    with_flags(spec(&["disconnect", "down"], 1), &["--all"]),
    with_flags(spec(&["reconnect"], 1), &["--wait"]),
    spec(&["ack", "dismiss"], 1),
    spec(&["signin", "sign-in"], 1),
    spec(&["check"], 1),
    with_flags(spec(&["why"], 1), &["--json"]),
    with_flags(spec(&["map"], 0), &["--json"]),
    spec(&["wifi"], 2),
    spec(&["portal"], 0),
    with_flags(spec(&["status"], 0), &["--json"]),
    with_valued(
        with_flags(spec(&["history"], 0), &["--json"]),
        &["--count", "-n"],
    ),
    with_flags(spec(&["doctor"], 0), &["--repair", "--json"]),
];

/// The drawer's tabs, for `--tab`.
const TABS: [&str; 6] = ["now", "wifi", "map", "checks", "doctor", "history"];

/// A command line, checked against its [`Spec`].
#[derive(Debug, Default, PartialEq)]
struct Args {
    positional: Option<String>,
    second: Option<String>,
    flags: Vec<String>,
    values: Vec<(String, String)>,
    /// `--help` somewhere: say what the command does instead of doing it.
    help: bool,
}

impl Args {
    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|f| f == name)
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Reads a command's arguments. Anything it does not know is an error, so a
/// typo never runs the command as if the rest had not been there.
fn parse(spec: &Spec, args: &[String]) -> Result<Args, String> {
    let mut out = Args::default();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        out.help = true;
        return Ok(out);
    }
    let mut positional = vec![];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        if spec.flags.contains(&name) && inline.is_none() {
            out.flags.push(name.to_string());
        } else if spec.valued.contains(&name) {
            let v = inline
                .or_else(|| it.next().cloned())
                .ok_or_else(|| format!("{name} needs a value"))?;
            out.values.push((name.to_string(), v));
        } else if a.starts_with('-') {
            return Err(format!("unknown option `{a}`"));
        } else {
            positional.push(a.clone());
        }
    }
    if positional.len() > spec.takes {
        return Err(format!("unexpected argument `{}`", positional[spec.takes]));
    }
    let mut it = positional.into_iter();
    out.positional = it.next();
    out.second = it.next();
    Ok(out)
}

/// The part of the usage about one command.
fn help_for(command: &str) -> String {
    let mut out = String::new();
    let mut on = false;
    for line in HELP.lines() {
        if let Some(rest) = line.strip_prefix("  tablet ") {
            on = rest
                .split("  ")
                .next()
                .unwrap_or_default()
                .split([' ', '|'])
                .any(|w| w == command);
        } else if !line.starts_with("   ") {
            on = false;
        }
        if on {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn misused(command: &str, why: &str) -> i32 {
    eprintln!("tablet {command}: {why}");
    eprint!("{}", help_for(command));
    USAGE
}

pub fn run(args: &[String]) -> Result<i32> {
    let rest = args.get(1..).unwrap_or(&[]);
    let Some(command) = args.first().map(String::as_str) else {
        print!("{HELP}");
        return Ok(0);
    };
    match command {
        "help" | "-h" | "--help" => {
            match rest.first() {
                Some(c) if !help_for(c).is_empty() => print!("{}", help_for(c)),
                _ => print!("{HELP}"),
            }
            return Ok(0);
        }
        "-V" | "--version" | "version" => {
            println!("tablet {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        "need" => return need(rest),
        // The management driver's start command, run by the daemon.
        "openvpn-start" => {
            let (Some(ovpn), Some(secs)) = (rest.first(), rest.get(1)) else {
                return Ok(misused(
                    command,
                    "openvpn-start <ovpn> <seconds> [<opener>]",
                ));
            };
            let secs: u64 = secs.parse().unwrap_or(300);
            let opener = rest.get(2).map(String::as_str).unwrap_or("xdg-open");
            return crate::driver::management::start(
                std::path::Path::new(ovpn),
                std::time::Duration::from_secs(secs),
                opener,
            );
        }
        #[cfg(target_os = "macos")]
        "helper" => {
            return match rest.first().map(String::as_str) {
                Some("serve") => crate::driver::helper::serve(),
                Some("install") => crate::driver::helper::install(),
                _ => Ok(misused(command, "helper install | serve")),
            };
        }
        _ => {}
    }
    let Some(spec) = SPECS.iter().find(|s| s.names.contains(&command)) else {
        eprintln!("tablet: unknown command `{command}` (try `tablet --help`)");
        return Ok(USAGE);
    };
    let name = spec.names[0];
    let a = match parse(spec, rest) {
        Ok(a) if a.help => {
            print!("{}", help_for(name));
            return Ok(0);
        }
        Ok(a) => a,
        Err(e) => return Ok(misused(name, &e)),
    };
    let profile = a.positional.clone();
    match name {
        "daemon" => crate::daemon::run(),
        "restart" => restart(a.flag("--force")),
        "bar" => bar(),
        "toggle" | "show" => match a.value("--tab") {
            Some(t) if !TABS.contains(&t) => Ok(misused(
                name,
                &format!("there is no tab `{t}`; there are {}", TABS.join(", ")),
            )),
            _ => open(name == "toggle", &a),
        },
        "hide" => {
            if tablet_core::transport::daemon_alive() {
                send(&Request::Hide)?;
            }
            Ok(0)
        }
        "connect" | "reconnect" => {
            let wait = profile.clone();
            let req = if name == "connect" {
                Request::Connect { profile }
            } else {
                Request::Reconnect { profile }
            };
            match self::command(req)? {
                0 if a.flag("--wait") => wait_for(wait),
                code => Ok(code),
            }
        }
        "disconnect" if a.flag("--all") && profile.is_some() => {
            Ok(misused(name, "name a profile or say --all, not both"))
        }
        "disconnect" => self::command(Request::Disconnect {
            session: None,
            profile: if a.flag("--all") {
                None
            } else {
                Some(profile.map_or_else(default_name, Ok)?)
            },
        }),
        "ack" => self::command(Request::Ack { profile }),
        "signin" => self::command(Request::OpenSignIn { profile }),
        "check" => check(profile),
        "why" => match profile {
            Some(target) => why(&target, a.flag("--json")),
            None => Ok(misused(name, "which host?")),
        },
        "map" => map_cmd(a.flag("--json")),
        "wifi" => wifi_cmd(profile.as_deref(), a.second.as_deref()),
        "portal" => self::command(Request::OpenPortal),
        "status" => status(a.flag("--json")),
        "history" => {
            let count = match a.value("--count").or_else(|| a.value("-n")) {
                None => 20,
                Some(n) => match n.parse() {
                    Ok(n) => n,
                    Err(_) => return Ok(misused(name, &format!("`{n}` is not a number"))),
                },
            };
            history(count, a.flag("--json"))
        }
        "doctor" => doctor(a.flag("--repair"), a.flag("--json")),
        other => Err(anyhow!("`{other}` is not wired up")),
    }
}

/// The default profile, as the daemon has it: a config that was broken since
/// leaves the last one that worked in place.
fn default_name() -> Result<String> {
    ensure_daemon()?;
    let s = snapshot().ok_or_else(|| anyhow!("the Tablet daemon did not answer"))?;
    default_of(&s)
}

fn default_of(s: &Snapshot) -> Result<String> {
    if let Some(p) = s.default_profile() {
        return Ok(p.name.clone());
    }
    Err(match &s.config_error {
        Some(e) => anyhow!("there are no profiles, and the config is broken: {e}"),
        None => anyhow!(
            "no profiles yet: add a [[profile]] to {}",
            paths::tilde(&paths::config_file())
        ),
    })
}

fn send(req: &Request) -> Result<Option<String>> {
    let r = tablet_core::protocol::request(req)?;
    match r.error {
        Some(e) => Err(anyhow!(e)),
        None => Ok(r.message),
    }
}

/// Bar clicks and commands: start the daemon if needed, then ask it.
fn command(req: Request) -> Result<i32> {
    ensure_daemon()?;
    tell_desktop();
    if let Some(m) = send(&req)? {
        println!("{m}");
    }
    Ok(0)
}

/// Tells the daemon which desktop this is, for what it starts there. An
/// older daemon does not know the request, and nothing depends on it.
fn tell_desktop() {
    if let Some(req) = tablet_core::protocol::desktop() {
        let _ = tablet_core::protocol::request_within(&req, Duration::from_secs(1));
    }
}

/// Waits until a profile that was just connected works, or does not.
fn wait_for(profile: Option<String>) -> Result<i32> {
    let name = profile.map_or_else(default_name, Ok)?;
    let mut said = None;
    loop {
        std::thread::sleep(Duration::from_millis(400));
        let Some(s) = snapshot() else {
            return Err(anyhow!("the daemon went away"));
        };
        let p = s
            .profile(&name)
            .ok_or_else(|| anyhow!(unknown_profile(&s, &name)))?;
        if let Some((text, code)) = outcome(p) {
            println!("{text}");
            return Ok(code);
        }
        match p.phase {
            Phase::SignIn if said != Some(Phase::SignIn) => {
                println!(
                    "{name} waits for you: {}",
                    p.reason.as_deref().unwrap_or("a sign-in")
                );
            }
            _ => {}
        }
        said = Some(p.phase);
    }
}

/// How a connect ended, once it has: what to say, and the exit status.
fn outcome(p: &ProfileView) -> Option<(String, i32)> {
    if p.usable {
        return Some((format!("{} is connected", p.name), 0));
    }
    if let Some(why) = &p.blocked {
        return Some((format!("{} is connected, but {why}", p.name), VPN_DOWN));
    }
    matches!(
        p.phase,
        Phase::Failed | Phase::Dropped | Phase::Stale | Phase::Off
    )
    .then(|| {
        (
            format!(
                "{} is {}{}",
                p.name,
                p.phase.label(),
                p.reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            ),
            VPN_DOWN,
        )
    })
}

/// Asks the daemon to quit and waits until that daemon is gone.
fn stop_daemon() -> bool {
    use std::io::{BufRead, BufReader};
    let Ok(mut s) = tablet_core::transport::connect_with(Some(Duration::from_secs(2))) else {
        return true;
    };
    let line = serde_json::to_string(&Request::Quit).unwrap_or_default();
    if writeln!(s, "{line}").is_err() {
        return true;
    }
    let mut lines = BufReader::new(s).lines();
    let ok = match lines.next() {
        Some(Ok(reply)) => {
            serde_json::from_str::<tablet_core::protocol::Reply>(&reply).is_ok_and(|r| r.ok)
        }
        _ => true,
    };
    ok && lines.all(|l| l.is_ok())
}

/// Kills a daemon that does not answer: the process in its lock file, when
/// that is a tablet.
#[cfg(target_os = "linux")]
fn kill_daemon() -> Result<()> {
    let pid =
        tablet_core::transport::holder().ok_or_else(|| anyhow!("no daemon says it is running"))?;
    let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
    if comm.trim() != "tablet" {
        return Err(anyhow!("process {pid} is not a tablet daemon"));
    }
    // SAFETY: a signal to a process that was just looked at.
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    std::thread::sleep(Duration::from_millis(300));
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn kill_daemon() -> Result<()> {
    Err(anyhow!("end the tablet process yourself"))
}

fn restart(force: bool) -> Result<i32> {
    let alive = tablet_core::transport::daemon_alive();
    if alive && !stop_daemon() {
        if !force {
            return Err(anyhow!(
                "the running daemon does not answer; `tablet restart --force` ends it"
            ));
        }
        kill_daemon()?;
    } else if !alive && tablet_core::transport::locked() {
        // Its socket was removed: it runs, and nobody can reach it.
        if !force {
            return Err(anyhow!(
                "a daemon is running that nobody can reach (its socket is gone); `tablet restart --force` ends it"
            ));
        }
        kill_daemon()?;
    }
    if !start_unit() {
        start_daemon()?;
    }
    println!("tablet: daemon restarted; the drawer starts on the next click");
    Ok(0)
}

/// Starts the daemon in the background when it is not running. A daemon
/// whose binary an upgrade replaced is swapped for the new one first.
fn ensure_daemon() -> Result<Option<std::process::Child>> {
    if tablet_core::transport::daemon_alive() {
        let stale = tablet_core::protocol::request_within(&Request::Ping, Duration::from_secs(1))
            .is_ok_and(|r| r.stale);
        if !stale || !stop_daemon() {
            return Ok(None);
        }
    }
    if start_unit() {
        return Ok(None);
    }
    start_daemon().map(Some)
}

const UNIT: &str = "tablet.service";

/// Has systemd start the daemon, when that is its job (the unit is enabled),
/// and waits for it to answer. A daemon started from here instead would live
/// in the caller's control group and die with it: Gantry's or waybar's when
/// `tablet bar` finds the daemon gone, as it does after every upgrade. False
/// when it is not systemd's, or systemd could not.
fn start_unit() -> bool {
    // A dev build's daemon is never the installed one.
    if std::env::var_os("TABLET_RUNTIME_DIR").is_some_and(|d| !d.is_empty())
        || !bar_anchor::systemd::owns(UNIT)
        || !bar_anchor::systemd::start(UNIT)
    {
        return false;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    while std::time::Instant::now() < deadline {
        if daemon_answers() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn daemon_answers() -> bool {
    tablet_core::protocol::request_within(&Request::Ping, Duration::from_millis(500)).is_ok()
}

/// Starts a daemon in the background and waits until one answers. A new
/// daemon gives up when another holds the lock; one that gave up while
/// nobody answers is started again (the old one was just leaving).
/// Callers that stay alive (such as `tablet bar`) reap the returned handle;
/// short-lived CLI commands drop it and let init adopt the detached daemon.
fn start_daemon() -> Result<std::process::Child> {
    let exe = paths::exe().ok_or_else(|| anyhow!("cannot find the tablet binary"))?;
    let log = paths::daemon_log();
    let spawn = || -> Result<std::process::Child> {
        let out = paths::open_log(&log)?;
        let mut cmd = std::process::Command::new(&exe);
        cmd.arg("daemon")
            .stdin(std::process::Stdio::null())
            .stdout(out.try_clone()?)
            .stderr(out);
        detach(&mut cmd);
        Ok(cmd.spawn()?)
    };
    let mut child = spawn()?;
    let mut tries = 3;
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        if daemon_answers() {
            return Ok(child);
        }
        if let Ok(Some(_)) = child.try_wait() {
            if tries == 0 {
                break;
            }
            tries -= 1;
            std::thread::sleep(Duration::from_millis(400));
            child = spawn()?;
        }
    }
    let said = std::fs::read(&log)
        .ok()
        .and_then(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .last()
                .map(|l| format!(": {}", l.trim_start_matches("tablet: ")))
        })
        .unwrap_or_default();
    if tablet_core::transport::locked() {
        return Err(anyhow!(
            "a daemon is running that nobody can reach; `tablet restart --force` ends it"
        ));
    }
    Err(anyhow!(
        "the daemon did not start{said} (see {})",
        paths::tilde(&log)
    ))
}

fn open(toggle: bool, args: &Args) -> Result<i32> {
    let (cfg, _) = Config::load();
    // Ask the compositor first: the cursor is still on the icon.
    let hint = tablet_core::waybar::load_layout()
        .unwrap_or_default()
        .hint();
    let anchor = bar_anchor::anchor(&cfg.bar.namespace, hint, args.flag("--center"));
    ensure_daemon()?;
    tell_desktop();
    let tab = args.value("--tab").map(String::from);
    send(&if toggle {
        Request::Toggle { anchor, tab }
    } else {
        Request::Show { anchor, tab }
    })?;
    Ok(0)
}

/// Runs `cmd` in its own session so restarting the bar does not take it down.
/// Only `setsid` runs in `pre_exec` (async-signal-safe).
#[cfg(unix)]
pub(crate) fn detach(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: setsid is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
}

/// No console window, and out of the console's process group, so closing
/// the terminal that started it does not end the daemon.
#[cfg(windows)]
pub(crate) fn detach(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
    cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
}

/// Runs `cmd` in place of this process. Windows has no exec, so there it
/// runs the command, waits, and exits with its status. Returns only when
/// the command cannot be run.
fn exec(cmd: &mut std::process::Command) -> std::io::Error {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.exec()
    }
    #[cfg(windows)]
    {
        match cmd.status() {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => e,
        }
    }
}

/// Runs the new `tablet bar` in this process after an upgrade replaced the
/// binary.
fn reexec_bar() {
    if let Some(exe) = paths::exe() {
        let err = exec(std::process::Command::new(exe).arg("bar"));
        eprintln!("tablet: cannot restart the bar module: {err}");
    }
}

/// How long the bar takes a daemon that says nothing at its word before it
/// asks whether it is still there.
const BAR_QUIET: Duration = Duration::from_secs(60);

fn bar() -> Result<i32> {
    use tablet_core::protocol::Next;
    let (cfg, _) = Config::load();
    let offline = serde_json::to_string(&tablet_core::bar::offline(&cfg))?;
    let mut out = std::io::stdout().lock();
    let mut last = String::new();
    let mut started: Option<std::time::Instant> = None;
    let mut spawned: Vec<std::process::Child> = vec![];
    let mut print = |line: &str, last: &mut String| -> std::io::Result<()> {
        if line != last {
            writeln!(out, "{line}")?;
            out.flush()?;
            *last = line.to_string();
        }
        Ok(())
    };
    loop {
        spawned.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
        if paths::exe_replaced() {
            reexec_bar();
        }
        match tablet_core::protocol::subscribe_bar(BAR_QUIET) {
            Ok(mut lines) => {
                tell_desktop();
                // What the daemon said last, for when it answers again.
                let mut said: Option<String> = None;
                loop {
                    match lines.next_line() {
                        Next::Line(l) => {
                            print(&l, &mut last)?;
                            said = Some(l);
                        }
                        Next::Quiet => {
                            if paths::exe_replaced() {
                                break;
                            }
                            if unread() {
                                return Ok(0);
                            }
                            // One that hangs knows nothing of the tunnel.
                            let up = tablet_core::protocol::request_within(
                                &Request::Ping,
                                Duration::from_secs(5),
                            )
                            .is_ok_and(|r| r.ok);
                            match (&said, up) {
                                (Some(l), true) => print(l, &mut last)?,
                                (None, true) => {}
                                (_, false) => print(&offline, &mut last)?,
                            }
                        }
                        Next::End => break,
                    }
                }
                if paths::exe_replaced() {
                    continue;
                }
            }
            Err(_) if started.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) => {
                started = Some(std::time::Instant::now());
                if let Ok(Some(child)) = ensure_daemon() {
                    spawned.push(child);
                }
                continue;
            }
            Err(_) => {}
        }
        print(&offline, &mut last)?;
        if unread() {
            return Ok(0);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// Whoever read our output is gone. A lamp that does not change writes
/// nothing, so no broken pipe would ever say so, and a bar that crashed left
/// one of these behind each time.
fn unread() -> bool {
    #[cfg(unix)]
    {
        let mut p = libc::pollfd {
            fd: libc::STDOUT_FILENO,
            events: 0,
            revents: 0,
        };
        // SAFETY: one valid pollfd, and no waiting.
        unsafe { libc::poll(&mut p, 1, 0) > 0 && p.revents & libc::POLLERR != 0 }
    }
    #[cfg(not(unix))]
    false
}

fn snapshot() -> Option<Snapshot> {
    tablet_core::protocol::request(&Request::Snapshot)
        .ok()?
        .snapshot
        .map(|s| *s)
}

/// One profile in a line: `work  held 2h 14m · tun0 · vpn.example.com`.
fn profile_line(p: &ProfileView, t: f64) -> String {
    let mut s = format!("{:<10}{}", p.name, p.phase.label());
    match p.phase {
        Phase::Held | Phase::Stale | Phase::Reconnecting => {
            if let Some(at) = p.connected_at {
                s.push_str(&format!(" {}", span(t - at)));
            }
        }
        Phase::Off => {}
        _ => s.push_str(&format!(" since {}", when(p.since, t))),
    }
    if let Some(sess) = &p.session {
        if !sess.device.is_empty() {
            s.push_str(&format!(" \u{b7} {}", sess.device));
        }
        if !sess.server.is_empty() {
            s.push_str(&format!(" \u{b7} {}", sess.server));
        }
    }
    if p.default {
        s.push_str(" (default)");
    }
    s
}

fn status(json: bool) -> Result<i32> {
    ensure_daemon()?;
    let Some(s) = snapshot() else {
        println!(
            "{}",
            if json {
                "null"
            } else {
                "The Tablet daemon did not answer."
            }
        );
        return Ok(1);
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(0);
    }
    let t = now();
    if s.unknown {
        println!("openvpn3 has not answered yet: what is off may be up.");
    }
    if s.profiles.is_empty() {
        println!(
            "No profiles yet: add a [[profile]] to {}.",
            paths::tilde(&paths::config_file())
        );
    }
    for p in &s.profiles {
        println!("{}", profile_line(p, t));
        if let Some(r) = &p.reason
            && p.phase != Phase::Held
        {
            println!("          {r}");
        }
        if let Some(c) = &p.checks {
            println!(
                "          checked {}: {}/{} probes answered{}",
                ago(t - c.at),
                c.probes.len() - c.failed(),
                c.probes.len(),
                p.health
                    .describe(c)
                    .map(|d| format!("; {d}"))
                    .unwrap_or_default()
            );
        }
        if p.signin_page {
            println!(
                "          a sign-in page is waiting: `tablet signin {}`",
                p.name
            );
        }
    }
    for o in &s.others {
        println!(
            "{:<10}{} \u{b7} {} (no profile)",
            "-",
            o.status.describe(),
            o.config_name
        );
    }
    for a in &s.asks {
        println!(
            "asking    {} wants {}: {}",
            if a.requester.is_empty() {
                "an agent"
            } else {
                &a.requester
            },
            a.profile,
            a.reason
        );
    }
    let client = if s.doctor.unsupported.is_some() {
        "vpn"
    } else {
        "openvpn3"
    };
    println!("{:<10}{}", client, s.doctor.summary());
    if let Some(e) = &s.config_error {
        println!("\nconfig: {e}");
    }
    Ok(0)
}

/// Asks for a check and returns the snapshot after it.
fn checked(profile: Option<String>) -> Result<Snapshot> {
    let r = tablet_core::protocol::request(&Request::Check { profile })?;
    match (r.error, r.snapshot) {
        (Some(e), _) => Err(anyhow!(e)),
        (None, Some(s)) => Ok(*s),
        (None, None) => Err(anyhow!("the daemon sent no snapshot")),
    }
}

fn check(profile: Option<String>) -> Result<i32> {
    ensure_daemon()?;
    let s = checked(profile.clone())?;
    let t = now();
    let mut bad = false;
    let shown: Vec<&ProfileView> = s
        .profiles
        .iter()
        .filter(|p| match &profile {
            Some(n) => &p.name == n,
            None => p.phase != Phase::Off,
        })
        .collect();
    if shown.is_empty() {
        println!("Nothing is connected.");
        return Ok(VPN_DOWN);
    }
    for p in shown {
        println!("{}", profile_line(p, t));
        if p.phase != Phase::Held {
            bad = true;
            if let Some(r) = &p.reason {
                println!("  {:<6}{r}", "why");
            }
        }
        if let Some(c) = &p.checks {
            bad |= p.health.degraded();
            if c.offline {
                println!("  {:<6}this machine has no default route", "fail");
            }
            let width = c.probes.iter().map(|p| p.target.len()).max().unwrap_or(0) + 2;
            for pr in &c.probes {
                let around = pr.bypasses(&c.device);
                println!(
                    "  {:<6}{:<width$}{}",
                    match (pr.ok, around) {
                        (true, false) => "ok",
                        (true, true) => "warn",
                        (false, _) => "fail",
                    },
                    pr.target,
                    if around {
                        format!(
                            "{} ms, but through {} and not {}",
                            pr.ms,
                            pr.via.as_deref().unwrap_or_default(),
                            c.device
                        )
                    } else if pr.ok {
                        format!("{} ms", pr.ms)
                    } else {
                        pr.error.clone().unwrap_or_default()
                    }
                );
            }
            if c.probes.is_empty() {
                println!("  {:<6}no probes: nothing proves the tunnel works", "info");
            }
            match (&c.dns, c.dns_missing.is_empty()) {
                (Some(d), true) => println!(
                    "  {:<6}DNS: {} \u{b7} {}",
                    "ok",
                    if d.servers.is_empty() {
                        "no resolvers".into()
                    } else {
                        d.servers.join(", ")
                    },
                    if d.domains.is_empty() {
                        "no domains".into()
                    } else {
                        d.domains.join(" ")
                    }
                ),
                (Some(_), false) => {
                    println!("  {:<6}DNS is missing {}", "fail", c.dns_missing.join(", "));
                }
                (None, _) => {}
            }
            if let Some(why) = &c.dns_unknown {
                println!("  {:<6}DNS was not checked: {why}", "info");
            }
            if c.dns_applied {
                println!("  {:<6}Tablet set the DNS itself", "note");
            }
            if let Some(e) = &c.dns_error {
                println!("  {:<6}setting the DNS failed: {e}", "fail");
            }
        }
        if let Some(sess) = &p.session {
            let quiet = p
                .silent_for
                .map(|q| format!(", nothing from the server for {}", span(q)))
                .unwrap_or_default();
            println!(
                "  {:<6}traffic: {} in, {} out, {} keepalive timeouts, {} reconnects{quiet}",
                match (p.silent_for, p.phase) {
                    (Some(_), _) => "warn",
                    (None, Phase::Held) => "ok",
                    _ => "info",
                },
                bytes(sess.stat("BYTES_IN") as f64),
                bytes(sess.stat("BYTES_OUT") as f64),
                sess.stat("KEEPALIVE_TIMEOUT"),
                sess.stat("N_RECONNECT"),
            );
        }
    }
    Ok(if bad { VPN_DOWN } else { 0 })
}

fn why(target: &str, json: bool) -> Result<i32> {
    let (cfg, broken) = Config::load();
    if let Some(e) = broken {
        return Err(anyhow!(
            "the config is broken, so there is no telling which profile that needs: {e}"
        ));
    }
    let _ = ensure_daemon();
    if let Ok(reply) = tablet_core::protocol::request(&Request::Why {
        target: target.to_string(),
    }) && let Some(trace) = reply.trace
    {
        if json {
            println!("{}", serde_json::to_string_pretty(&trace)?);
        } else {
            println!("{}", route::format_trace_text(&trace));
        }
        return Ok(trace.exit_code);
    }
    let host = route::host_of(target);
    match route::why(&cfg, target) {
        Route::Unknown => {
            println!(
                "{host} is not under any profile's zones, so Tablet has nothing to say about it."
            );
            Ok(0)
        }
        Route::Outside { profile, note } => {
            println!("{host} does not go through {profile}: {note}");
            Ok(0)
        }
        Route::Through { profiles, zone } => {
            let Some(s) = snapshot() else {
                println!(
                    "{host} needs {} (zone {zone}); the Tablet daemon did not answer.",
                    profiles.join(" or ")
                );
                return Ok(1);
            };
            let views: Vec<&ProfileView> = profiles.iter().filter_map(|n| s.profile(n)).collect();
            let Some(p) = views
                .iter()
                .find(|v| v.phase == Phase::Held)
                .or_else(|| views.iter().find(|v| v.default))
                .or_else(|| views.first())
            else {
                println!(
                    "{host} needs {} (zone {zone}); the daemon does not know it (yet).",
                    profiles.join(" or ")
                );
                return Ok(1);
            };
            // A verdict about a tunnel that is up comes from looking now.
            let p = if p.phase == Phase::Held {
                checked(Some(p.name.clone()))?
                    .profile(&p.name)
                    .cloned()
                    .unwrap_or_default()
            } else {
                (*p).clone()
            };
            let tunnels: Vec<&str> = s
                .profiles
                .iter()
                .filter_map(|p| p.session.as_ref().map(|x| x.device.as_str()))
                .collect();
            let offline = tablet_core::checks::offline(&tunnels);
            let (text, code) = verdict(&host, &p, offline, now());
            println!(
                "{host} needs {} (zone {zone}). {text}",
                profiles.join(" or ")
            );
            Ok(code)
        }
    }
}

fn map_cmd(json: bool) -> Result<i32> {
    ensure_daemon()?;
    let Some(s) = snapshot() else {
        return Err(anyhow!("the Tablet daemon did not answer"));
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&s.network)?);
        return Ok(0);
    }
    let net = &s.network;
    println!(
        "backend: {}  online: {}  default: {}",
        if net.backend.is_empty() {
            "none"
        } else {
            &net.backend
        },
        if net.online { "yes" } else { "no" },
        net.default_device.as_deref().unwrap_or("-")
    );
    println!("\nINTERFACES");
    for l in &net.links {
        let addr = l.primary_addr().unwrap_or("-");
        let spd = l.speed_label().unwrap_or_default();
        println!(
            "  {:<10} {:<10} {:<14} {:<18} {} rx_drop={}",
            l.name,
            l.kind.label(),
            l.oper.as_str(),
            addr,
            spd,
            l.counters.rx_dropped
        );
    }
    println!("\nROUTES");
    for r in &net.routes {
        let gw = r
            .gateway
            .as_deref()
            .map(|g| format!("via {g}"))
            .unwrap_or_else(|| "link".into());
        println!(
            "  {:<22} {:<18} dev {:<10} metric {}",
            r.dst, gw, r.device, r.metric
        );
    }
    println!("\nDNS ({})", net.resolver.mode);
    for l in &net.resolver.links {
        println!(
            "  {:<10} servers=[{}] domains=[{}] default_route={}",
            l.device,
            l.servers.join(", "),
            l.domains.join(" "),
            l.default_route
        );
    }
    Ok(0)
}

fn wifi_cmd(action: Option<&str>, arg: Option<&str>) -> Result<i32> {
    ensure_daemon()?;
    match action {
        None => {
            let Some(s) = snapshot() else {
                return Err(anyhow!("the Tablet daemon did not answer"));
            };
            let w = &s.network.wifi;
            if w.backend == "none" {
                println!("no Wi-Fi backend running (install iwd or NetworkManager)");
                return Ok(0);
            }
            println!(
                "wi-fi: {} ({}) powered={}",
                w.device.as_deref().unwrap_or("-"),
                w.backend,
                if w.powered { "on" } else { "off" }
            );
            for n in &w.networks {
                println!(
                    "  {} {:<24} {:>4} dBm  {:<7} {:<7}{}",
                    if n.connected { "*" } else { " " },
                    // Whoever is in range chose it.
                    tablet_core::text::clean(&n.ssid),
                    n.rssi_dbm,
                    n.band,
                    n.security.label(),
                    if n.saved { " saved" } else { "" }
                );
            }
            Ok(0)
        }
        Some("on") => command(Request::WifiPower { enabled: true }),
        Some("off") => command(Request::WifiPower { enabled: false }),
        Some("scan") => {
            let r = tablet_core::protocol::request(&Request::WifiScan)?;
            if let Some(e) = r.error {
                return Err(anyhow!(e));
            }
            let code = wifi_cmd(None, None)?;
            // The scan has only begun: this is the list from before it.
            eprintln!("tablet: scanning. `tablet wifi` lists what it finds in a few seconds");
            Ok(code)
        }
        Some("disconnect") => command(Request::WifiDisconnect),
        Some("forget") => {
            let Some(ssid) = arg else {
                return Ok(misused("wifi", "forget <ssid>"));
            };
            command(Request::WifiForget {
                ssid: ssid.to_string(),
            })
        }
        Some("connect") => {
            let Some(ssid) = arg else {
                return Ok(misused("wifi", "connect <ssid>"));
            };
            // Optional passphrase read securely from stdin when piped or prompted with echo off, never argv.
            let passphrase = if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
                let need_pw = snapshot().is_none_or(|s| {
                    // An open twin may be the first of them. It is joined last.
                    let mut named = s.network.wifi.networks.iter().filter(|n| n.ssid == ssid);
                    let known = named.clone().next().is_some();
                    !known || !named.clone().any(|n| n.saved) && named.any(|n| n.security.asks())
                });
                if need_pw {
                    match read_passphrase_tty(&format!("Passphrase for {ssid}: ")) {
                        Passphrase::Entered(pw) => pw,
                        #[cfg(unix)]
                        Passphrase::Interrupted(sig) => {
                            // SAFETY: termios and original signal dispositions
                            // have already been restored before re-raising.
                            unsafe {
                                libc::raise(sig);
                            }
                            return Ok(128 + sig);
                        }
                    }
                } else {
                    None
                }
            } else {
                let mut line = String::new();
                std::io::stdin().read_line(&mut line).ok();
                let t = line.trim_end_matches(['\r', '\n']).to_string();
                unsafe {
                    for b in line.as_bytes_mut() {
                        std::ptr::write_volatile(b, 0);
                    }
                }
                (!t.is_empty()).then(|| tablet_core::protocol::SecretString::new(t))
            };
            command(Request::WifiConnect {
                ssid: ssid.to_string(),
                passphrase,
                security: None,
                hidden: false,
                auto_connect: true,
            })
        }
        Some(other) => Ok(misused("wifi", &format!("unknown action `{other}`"))),
    }
}

enum Passphrase {
    Entered(Option<tablet_core::protocol::SecretString>),
    #[cfg(unix)]
    Interrupted(libc::c_int),
}

#[cfg(unix)]
mod tty {
    use std::cell::UnsafeCell;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

    struct SavedTermios(UnsafeCell<libc::termios>);
    // SAFETY: written only while `TTY_LOCK` is held, `HAS_TERMIOS` is false,
    // and our signal handlers are not installed; read by the signal handler
    // only after `HAS_TERMIOS` is published with Release ordering.
    unsafe impl Sync for SavedTermios {}

    static TTY_LOCK: Mutex<()> = Mutex::new(());
    static SAVED_TERMIOS: SavedTermios = SavedTermios(UnsafeCell::new(
        // SAFETY: libc::termios is plain old data; overwritten before read.
        unsafe { std::mem::zeroed() },
    ));
    static HAS_TERMIOS: AtomicBool = AtomicBool::new(false);
    static TTY_FD: AtomicI32 = AtomicI32::new(-1);
    static WAKE_FD: AtomicI32 = AtomicI32::new(-1);
    static INTERRUPTED: AtomicI32 = AtomicI32::new(0);

    const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

    extern "C" fn on_tty_signal(sig: libc::c_int) {
        let _ = INTERRUPTED.compare_exchange(0, sig, Ordering::AcqRel, Ordering::Relaxed);
        if HAS_TERMIOS.load(Ordering::Acquire) {
            let tfd = TTY_FD.load(Ordering::Relaxed);
            if tfd >= 0 {
                // SAFETY: tcsetattr is async-signal-safe and SAVED_TERMIOS is
                // immutable while HAS_TERMIOS is true.
                unsafe {
                    libc::tcsetattr(tfd, libc::TCSANOW, SAVED_TERMIOS.0.get());
                }
            }
        }
        let wfd = WAKE_FD.load(Ordering::Relaxed);
        if wfd >= 0 {
            let b = 1u8;
            // SAFETY: write of 1 byte to a non-blocking pipe is async-signal-safe.
            unsafe {
                let _ = libc::write(wfd, (&raw const b).cast(), 1);
            }
        }
    }

    fn set_pipe_flags(fd: libc::c_int) {
        // SAFETY: valid open pipe descriptor.
        unsafe {
            let fd_flags = libc::fcntl(fd, libc::F_GETFD);
            if fd_flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl >= 0 {
                libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
            }
        }
    }

    struct Guard {
        tty_fd: libc::c_int,
        old: libc::termios,
        pipe_fds: [libc::c_int; 2],
        prev: [(libc::c_int, libc::sigaction); 3],
        installed: usize,
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            // SAFETY: restores termios before clearing globals and restoring
            // original signal dispositions; pipe fds close only after handlers
            // are restored so the handler can never touch a closed fd.
            unsafe {
                libc::tcsetattr(self.tty_fd, libc::TCSANOW, &self.old);
            }
            HAS_TERMIOS.store(false, Ordering::Release);
            TTY_FD.store(-1, Ordering::Release);
            WAKE_FD.store(-1, Ordering::Release);
            for i in (0..self.installed).rev() {
                let (sig, act) = &self.prev[i];
                unsafe {
                    libc::sigaction(*sig, act, std::ptr::null_mut());
                }
            }
            for fd in self.pipe_fds {
                if fd >= 0 {
                    unsafe {
                        libc::close(fd);
                    }
                }
            }
        }
    }

    pub(super) fn read_passphrase_from_fd(fd: libc::c_int, prompt: &str) -> super::Passphrase {
        use std::io::Write;
        let _lock = TTY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
            return super::Passphrase::Entered(None);
        }
        let mut pipe_fds = [-1; 2];
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            return super::Passphrase::Entered(None);
        }
        set_pipe_flags(pipe_fds[0]);
        set_pipe_flags(pipe_fds[1]);

        unsafe {
            *SAVED_TERMIOS.0.get() = old;
        }
        TTY_FD.store(fd, Ordering::Release);
        WAKE_FD.store(pipe_fds[1], Ordering::Release);
        INTERRUPTED.store(0, Ordering::Release);
        HAS_TERMIOS.store(true, Ordering::Release);

        let mut guard = Guard {
            tty_fd: fd,
            old,
            pipe_fds,
            prev: unsafe { std::mem::zeroed() },
            installed: 0,
        };
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_tty_signal as *const () as libc::sighandler_t;
        sa.sa_flags = 0;
        unsafe {
            libc::sigemptyset(&mut sa.sa_mask);
        }
        for sig in SIGNALS {
            let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
            if unsafe { libc::sigaction(sig, &sa, &mut prev) } == 0 {
                guard.prev[guard.installed] = (sig, prev);
                guard.installed += 1;
            }
        }

        let mut noecho = old;
        noecho.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) } != 0 {
            return super::Passphrase::Entered(None);
        }

        if !prompt.is_empty() {
            eprint!("{prompt}");
            let _ = std::io::stderr().flush();
        }

        let mut buf: Vec<u8> = Vec::new();
        const MAX_PASS: usize = 64 * 1024;
        loop {
            if INTERRUPTED.load(Ordering::Acquire) != 0 {
                break;
            }
            let mut pfds = [
                libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: pipe_fds[0],
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            if pfds[1].revents != 0 || INTERRUPTED.load(Ordering::Acquire) != 0 {
                break;
            }
            if pfds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                let mut byte = 0u8;
                let n = unsafe { libc::read(fd, (&raw mut byte).cast(), 1) };
                if n == 1 {
                    if byte == b'\n' {
                        break;
                    }
                    if buf.len() < MAX_PASS {
                        buf.push(byte);
                    }
                } else if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                } else {
                    break;
                }
            }
        }

        let sig = INTERRUPTED.load(Ordering::Acquire);
        let entered = if sig == 0 {
            let trimmed = buf.strip_suffix(b"\r").unwrap_or(&buf).to_vec();
            let s = String::from_utf8(trimmed).ok();
            s.filter(|v| !v.is_empty())
                .map(tablet_core::protocol::SecretString::new)
        } else {
            None
        };
        // SAFETY: scrubs raw passphrase bytes before freeing `buf`.
        unsafe {
            for b in &mut buf {
                std::ptr::write_volatile(b, 0);
            }
        }
        drop(guard);
        if !prompt.is_empty() {
            eprintln!();
        }
        if sig != 0 {
            super::Passphrase::Interrupted(sig)
        } else {
            super::Passphrase::Entered(entered)
        }
    }
}

#[cfg(unix)]
fn read_passphrase_tty(prompt: &str) -> Passphrase {
    use std::os::unix::io::AsRawFd;
    tty::read_passphrase_from_fd(std::io::stdin().as_raw_fd(), prompt)
}

#[cfg(not(unix))]
fn read_passphrase_tty(_prompt: &str) -> Passphrase {
    Passphrase::Entered(None)
}

/// What to say about a host that needs `p`, and the exit status: 75 when
/// the VPN (or this machine's network) is why it would fail.
pub(crate) fn verdict(host: &str, p: &ProfileView, offline: bool, t: f64) -> (String, i32) {
    use tablet_core::checks::Health;
    let name = &p.name;
    if offline && !p.usable {
        return (
            format!(
                "{name} is {}, and this machine has no network (no default route). Neither the VPN nor the service is to blame.",
                p.phase.label()
            ),
            VPN_DOWN,
        );
    }
    let count = p
        .checks
        .as_ref()
        .map(|c| {
            format!(
                "{}/{} probes answered {}",
                c.probes.len() - c.failed(),
                c.probes.len(),
                ago(t - c.at)
            )
        })
        .unwrap_or_default();
    let missing = || {
        p.checks
            .as_ref()
            .map(|c| c.dns_missing.join(", "))
            .unwrap_or_default()
    };
    let own = p.checks.as_ref().and_then(|c| {
        c.probes.iter().find(|pr| {
            tablet_core::checks::parse_target(&pr.target)
                .is_ok_and(|(h, _)| h.eq_ignore_ascii_case(host))
        })
    });
    match p.phase {
        Phase::Held if !p.usable => (
            match p.health {
                Health::Unchecked => format!("{name} is connected, but not checked yet."),
                Health::Dns => format!(
                    "{name} is connected, but its DNS is missing {}, and the names of its probes do not resolve. This is the VPN's DNS, not the service.",
                    missing()
                ),
                _ => format!(
                    "{name} says it is connected, but {count}. This is most likely the VPN, not the service."
                ),
            },
            VPN_DOWN,
        ),
        Phase::Held => {
            let text = match (own, p.health) {
                (Some(pr), Health::Partial) if !pr.ok => format!(
                    "{name} is connected and {count}, but {} did not answer ({}). The tunnel works: look at the service.",
                    pr.target,
                    pr.error.as_deref().unwrap_or("no answer")
                ),
                (_, Health::Unchecked) if count.is_empty() || count.starts_with("0/0") => format!(
                    "{name} is connected. It has no probes, so Tablet cannot confirm that it works."
                ),
                (_, Health::Unchecked) => format!(
                    "{name} is connected and {count}, but Tablet cannot tell that they went through it."
                ),
                (_, Health::Bypassed) => format!(
                    "{name} is connected, but its probes answer without going through it, so they do not confirm that it works."
                ),
                (_, Health::Dns) => format!(
                    "{name} is connected and {count}, but its DNS is missing {}. If {host} does not resolve, that is why.",
                    missing()
                ),
                _ => format!("{name} is connected, {count}. If {host} fails, look at the service."),
            };
            let code = if p.health == Health::Dns { VPN_DOWN } else { 0 };
            (text, code)
        }
        Phase::Off => (
            format!(
                "{name} is not connected. This is the VPN, not the service: `tablet need {name} -- <command>` asks for it."
            ),
            VPN_DOWN,
        ),
        ph => (
            format!(
                "{name} is {} since {}{}. This is the VPN, not the service.",
                ph.label(),
                when(p.since, t),
                p.reason
                    .as_deref()
                    .map(|r| format!(": {r}"))
                    .unwrap_or_default()
            ),
            VPN_DOWN,
        ),
    }
}

/// The nearest ancestor that is not a shell or a wrapper: the agent or
/// program that ran `tablet need`. Read from `/proc`, so empty on other
/// platforms.
#[cfg(not(target_os = "linux"))]
fn requester() -> String {
    String::new()
}

/// The nearest ancestor that is not a shell or a wrapper: the agent or
/// program that ran `tablet need`.
#[cfg(target_os = "linux")]
fn requester() -> String {
    const SKIP: [&str; 10] = [
        "sh", "bash", "zsh", "fish", "dash", "nu", "env", "timeout", "sudo", "tablet",
    ];
    let mut pid = std::os::unix::process::parent_id();
    for _ in 0..6 {
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        let comm = comm.trim().to_string();
        if comm.is_empty() {
            break;
        }
        if !SKIP.contains(&comm.as_str()) {
            return comm;
        }
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let Some(ppid) = stat
            .rfind(')')
            .and_then(|i| stat[i + 1..].split_whitespace().nth(1))
            .and_then(|p| p.parse::<u32>().ok())
        else {
            break;
        };
        if ppid <= 1 {
            break;
        }
        pid = ppid;
    }
    String::new()
}

#[derive(Debug, PartialEq)]
struct NeedArgs {
    profile: Option<String>,
    reason: String,
    timeout: u64,
    command: Vec<String>,
}

fn parse_need(args: &[String]) -> Result<NeedArgs> {
    let usage = || anyhow!("what to run goes after `--`");
    let split = args.iter().position(|a| a == "--").ok_or_else(usage)?;
    let (opts, command) = (&args[..split], &args[split + 1..]);
    if command.is_empty() {
        return Err(usage());
    }
    let mut out = NeedArgs {
        profile: None,
        reason: String::new(),
        timeout: 300,
        command: command.to_vec(),
    };
    let mut it = opts.iter();
    while let Some(a) = it.next() {
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let mut value = || inline.clone().or_else(|| it.next().cloned());
        match name {
            "--reason" => out.reason = value().ok_or_else(|| anyhow!("--reason needs a value"))?,
            "--timeout" => {
                out.timeout = value()
                    .and_then(|t| t.parse().ok())
                    .ok_or_else(|| anyhow!("--timeout takes a number of seconds"))?
            }
            s if s.starts_with('-') => return Err(anyhow!("unknown option `{s}`")),
            s if out.profile.is_none() => out.profile = Some(s.to_string()),
            _ => return Err(usage()),
        }
    }
    Ok(out)
}

fn need(args: &[String]) -> Result<i32> {
    // `--help` after `--` is the command's own.
    if args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--help" || a == "-h")
    {
        print!("{}", help_for("need"));
        return Ok(0);
    }
    let n = match parse_need(args) {
        Ok(n) => n,
        Err(e) => return Ok(misused("need", &format!("{e:#}"))),
    };
    let profile = match n.profile.clone() {
        Some(p) => p,
        None => default_name()?,
    };
    ensure_daemon()?;
    let Some(snap) = snapshot() else {
        eprintln!("tablet: the daemon did not answer, so the command did not run");
        return Ok(VPN_DOWN);
    };
    let Some(view) = snap.profile(&profile) else {
        return Err(anyhow!(unknown_profile(&snap, &profile)));
    };
    if !view.usable {
        eprintln!(
            "tablet: {profile} is {}; {}",
            view.phase.label(),
            if view.phase == Phase::Held {
                "waiting for its checks"
            } else {
                "asking on the bar (the lamp is amber)"
            }
        );
        let timeout = n.timeout.clamp(1, 3600);
        let asked = tablet_core::protocol::request_for(
            &Request::Ask {
                profile: profile.clone(),
                reason: n.reason.clone(),
                command: n.command.join(" "),
                cwd: std::env::current_dir()
                    .map(|d| d.display().to_string())
                    .unwrap_or_default(),
                requester: requester(),
                timeout,
            },
            Duration::from_secs(timeout + 10),
        );
        let r = match asked {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "tablet: the daemon went away while asking ({e:#}), so the command did not run"
                );
                return Ok(VPN_DOWN);
            }
        };
        if let Some(e) = r.error {
            eprintln!(
                "tablet: cannot use {profile}: {e}. The command needs the VPN, so it did not run."
            );
            return Ok(VPN_DOWN);
        }
        eprintln!(
            "tablet: {profile} is connected; running {}",
            n.command.join(" ")
        );
    }
    let err = exec(std::process::Command::new(&n.command[0]).args(&n.command[1..]));
    Err(anyhow!("cannot run {}: {err}", n.command[0]))
}

/// Which profiles there are, for someone who named another.
fn unknown_profile(s: &Snapshot, name: &str) -> String {
    if let Some(e) = &s.config_error {
        return format!("there is no profile `{name}`, and the config is broken: {e}");
    }
    let names: Vec<&str> = s.profiles.iter().map(|p| p.name.as_str()).collect();
    if names.is_empty() {
        format!(
            "there is no profile `{name}`; {} has none",
            paths::tilde(&paths::config_file())
        )
    } else {
        format!(
            "there is no profile `{name}`; there is {}",
            names.join(", ")
        )
    }
}

fn history(count: usize, json: bool) -> Result<i32> {
    let bytes = std::fs::read(paths::history_file()).unwrap_or_default();
    let entries = tablet_core::model::read_history(&bytes);
    if json {
        let newest: Vec<_> = entries.iter().rev().take(count).collect();
        println!("{}", serde_json::to_string_pretty(&newest)?);
        return Ok(0);
    }
    if entries.is_empty() {
        println!("Nothing has happened yet.");
    }
    let t = now();
    for e in entries.iter().rev().take(count) {
        println!(
            "{:<18}{:<10}{:<14}{}",
            when(e.at, t),
            e.who(),
            tablet_core::text::happened(&e.what),
            e.detail
        );
    }
    Ok(0)
}

thread_local! {
    /// The doctor's lines, collected for `--json` instead of printed.
    static COLLECTED: std::cell::RefCell<Option<Vec<serde_json::Value>>> =
        const { std::cell::RefCell::new(None) };
}

fn say(level: &str, what: &str, detail: &str) {
    let kept = COLLECTED.with_borrow_mut(|c| {
        c.as_mut().is_some_and(|v| {
            v.push(serde_json::json!({ "name": what, "level": level, "detail": detail }));
            true
        })
    });
    if kept {
        return;
    }
    if detail.is_empty() {
        println!("{level:<4} {what}");
    } else {
        println!("{level:<4} {what}: {detail}");
    }
}

fn report(ok: Option<bool>, what: &str, detail: &str) {
    say(
        match ok {
            Some(true) => "ok",
            Some(false) => "fail",
            None => "info",
        },
        what,
        detail,
    );
}

/// Something to look at that does not stop Tablet from working.
#[cfg(target_os = "linux")]
fn warn(what: &str, detail: &str) {
    say("warn", what, detail);
}

#[cfg(target_os = "linux")]
fn on_path(program: &str) -> Option<std::path::PathBuf> {
    if program.contains('/') {
        let p = paths::expand(program);
        return p.exists().then_some(p);
    }
    std::env::var_os("PATH")?
        .to_str()?
        .split(':')
        .map(|d| std::path::Path::new(d).join(program))
        .find(|p| p.is_file())
}

/// openvpn3, its libraries and services, the system bus and
/// systemd-resolved. Returns whether something failed.
#[cfg(target_os = "linux")]
fn doctor_client(cfg: &Config) -> bool {
    use crate::driver::dbus;
    let mut failed = false;
    let cmd = cfg
        .openvpn3
        .command
        .split_whitespace()
        .next()
        .unwrap_or("openvpn3")
        .to_string();
    match on_path(&cmd) {
        Some(p) => report(Some(true), "openvpn3", &p.display().to_string()),
        None => {
            failed = true;
            report(
                Some(false),
                "openvpn3",
                &format!("`{cmd}` is not installed or not on PATH"),
            );
        }
    }
    let found = tablet_core::doctor::examine(&cfg.doctor, now());
    if found.broken() {
        failed = true;
        report(Some(false), "libraries", &found.summary());
        if cfg.doctor.repair.trim().is_empty() {
            report(
                None,
                "repair",
                "rebuild or reinstall openvpn3 (an AUR build: `paru -S --rebuild openvpn3`), or set doctor.repair",
            );
        } else {
            report(
                None,
                "repair",
                &format!(
                    "`tablet doctor --repair` runs `{}`",
                    cfg.doctor.repair.trim()
                ),
            );
        }
    } else if found.checked == 0 && !found.not_installed {
        report(None, "libraries", &found.summary());
    } else if !found.not_installed {
        report(
            Some(true),
            "libraries",
            &format!(
                "all {} openvpn3 binaries find their libraries",
                found.checked
            ),
        );
    }
    if !found.outdated.is_empty() {
        warn(
            "services",
            &format!(
                "{} run a replaced binary; they restart when idle, or with `sudo pkill -f openvpn3-service-`",
                found.outdated.join(", ")
            ),
        );
    }
    match dbus::connect() {
        Ok(conn) => {
            let mgr = dbus::has_owner(&conn, tablet_core::openvpn::BUS);
            report(
                None,
                "session manager",
                if mgr {
                    "running"
                } else {
                    "not running (openvpn3 starts it with the first session)"
                },
            );
            let resolved = dbus::has_owner(&conn, dbus::RESOLVED);
            report(
                resolved.then_some(true),
                "systemd-resolved",
                if resolved {
                    "running: the tunnel's DNS can be checked"
                } else {
                    "not running: DNS checks are skipped"
                },
            );
        }
        Err(e) => {
            failed = true;
            report(Some(false), "system bus", &format!("{e:#}"));
        }
    }
    if cfg.profiles.iter().any(|p| p.apply_dns) {
        let found = |dir: &str| {
            std::path::Path::new(dir)
                .join("50-tablet.rules")
                .try_exists()
        };
        let looked = [
            found("/etc/polkit-1/rules.d"),
            found("/usr/share/polkit-1/rules.d"),
        ];
        let (ok, text) = if looked.iter().any(|l| matches!(l, Ok(true))) {
            (Some(true), "installed: Tablet may set the tunnel's DNS")
        } else if looked.iter().any(|l| l.is_err()) {
            (
                None,
                "only root may look in /etc/polkit-1/rules.d; `sudo ls` there shows whether 50-tablet.rules is installed",
            )
        } else {
            (
                Some(false),
                "apply_dns is on but packaging/polkit/50-tablet.rules is not installed",
            )
        };
        failed |= ok == Some(false);
        report(ok, "polkit rule", text);
        if std::path::Path::new(crate::daemon_net::UDEV_DNS_HOOK).exists() {
            report(
                None,
                "udev dns hook",
                "80-openvpn3-tun-dns.rules is present; safe to remove after verifying apply_dns on reconnect",
            );
        }
    }
    if let Ok(conn) = dbus::connect() {
        let netd = crate::driver::networkd::active(&conn);
        let wifi = crate::driver::wifi::detect(&conn, &cfg.network.backend);
        report(
            None,
            "net backend",
            &format!(
                "networkd={} wifi={}",
                if netd { "active" } else { "inactive" },
                wifi.as_str()
            ),
        );
        let res = crate::driver::resolved::summary(&conn, &Default::default(), None);
        if res.is_none() {
            warn("systemd-resolved", "running, and it does not answer");
        }
        if let Some(llmnr) = res.and_then(|r| r.llmnr_global) {
            report(
                (llmnr == "no").then_some(true),
                "LLMNR",
                &format!("global LLMNR={llmnr}"),
            );
        }
    }
    failed
}

#[cfg(not(target_os = "linux"))]
fn doctor_client(cfg: &Config) -> bool {
    let found = crate::driver::open()
        .map(|d| d.examine(&cfg.doctor, now()).summary())
        .unwrap_or_else(|e| format!("{e:#}"));
    report(Some(false), "VPN driver", &found);
    true
}

/// The Linux desktop pieces: the compositor, waybar and the drawer. Returns
/// whether something failed.
#[cfg(target_os = "linux")]
fn doctor_desktop() -> bool {
    let mut failed = false;
    match bar_anchor::compositor() {
        Some("Hyprland") => report(
            Some(true),
            "compositor",
            "Hyprland: the drawer opens from the clicked icon",
        ),
        Some(wm) => report(
            Some(true),
            "compositor",
            &format!("{wm}: the drawer opens on the clicked bar"),
        ),
        None => report(
            None,
            "compositor",
            "not Hyprland, sway or niri; the drawer opens centered",
        ),
    }
    let gantry = bar_anchor::gantry::running();
    if gantry {
        report(Some(true), "bar", "Gantry is running and hosts the lamp");
    }
    match tablet_core::waybar::config_path() {
        Some(p) => {
            let text = tablet_core::waybar::config_text(&p);
            let runs = text.contains("tablet bar");
            // Defining the module is not showing it.
            let listed = text.matches("\"custom/tablet\"").count() > 1;
            let path = paths::tilde(&p);
            match (runs, listed) {
                (true, true) => report(
                    Some(true),
                    "waybar config",
                    &format!("{path}: runs `tablet bar` and lists \"custom/tablet\""),
                ),
                (true, false) => warn(
                    "waybar config",
                    &format!(
                        "{path}: runs `tablet bar`, but \"custom/tablet\" is in no modules list"
                    ),
                ),
                // A config left over from before Gantry is nobody's bar.
                (false, _) if gantry => report(
                    None,
                    "waybar config",
                    &format!("{path}: no module runs `tablet bar`; Gantry shows the lamp"),
                ),
                (false, _) => {
                    failed = true;
                    report(
                        Some(false),
                        "waybar config",
                        &format!("{path}: no module runs `tablet bar`"),
                    );
                }
            }
            if text.contains("tablet flip") {
                warn(
                    "waybar config",
                    "`tablet flip` is gone; a click runs `tablet toggle` (README, Waybar)",
                );
            }
        }
        None if gantry => {}
        None => report(None, "waybar config", "not found"),
    }
    let board = paths::exe()
        .and_then(|e| e.parent().map(|d| d.join("tablet-board")))
        .filter(|p| p.exists());
    match board {
        Some(p) => report(Some(true), "drawer", &p.display().to_string()),
        None => warn(
            "drawer",
            "tablet-board not next to tablet; it must be on PATH",
        ),
    }
    failed
}

#[cfg(not(target_os = "linux"))]
fn doctor_desktop() -> bool {
    report(
        None,
        "drawer",
        "the waybar module and the drawer are Linux only; use the CLI here",
    );
    false
}

fn doctor(repair: bool, json: bool) -> Result<i32> {
    if repair {
        return command(Request::Repair);
    }
    if !json {
        return examine();
    }
    COLLECTED.set(Some(vec![]));
    let code = examine();
    let checks = COLLECTED.take().unwrap_or_default();
    let code = code?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({ "ok": code == 0, "checks": checks }))?
    );
    Ok(code)
}

fn examine() -> Result<i32> {
    let mut failed = false;
    let (cfg, err) = Config::load();
    match err {
        Some(e) => {
            failed = true;
            report(Some(false), "config", &e);
        }
        None if paths::config_file().exists() => report(
            Some(true),
            "config",
            &format!(
                "{}, {} profile{}",
                paths::tilde(&paths::config_file()),
                cfg.profiles.len(),
                if cfg.profiles.len() == 1 { "" } else { "s" }
            ),
        ),
        None => report(
            None,
            "config",
            &format!(
                "no {} yet: write a [[profile]] with a name and an ovpn file there (packaging/examples/config.toml shows every key)",
                paths::tilde(&paths::config_file())
            ),
        ),
    }
    for p in &cfg.profiles {
        if p.is_wg() {
            report(
                Some(true),
                &format!("profile {}", p.name),
                &format!("wg:{}", p.wg_device()),
            );
            continue;
        }
        let path = p.ovpn_path();
        let ok = path.exists();
        failed |= !ok;
        report(
            Some(ok),
            &format!("profile {}", p.name),
            &if ok {
                paths::tilde(&path)
            } else {
                format!("{} does not exist", paths::tilde(&path))
            },
        );
    }
    failed |= doctor_client(&cfg);
    let alive = tablet_core::transport::daemon_alive();
    let answers = alive && daemon_answers();
    let lost = !alive && tablet_core::transport::locked();
    failed |= (alive && !answers) || lost;
    report(
        match (alive, answers) {
            (false, _) if lost => Some(false),
            (false, _) => None,
            (true, ok) => Some(ok),
        },
        "daemon",
        match (alive, answers) {
            (false, _) if lost => "running, but its socket is gone (`tablet restart --force`)",
            (false, _) => "not running (`tablet bar` or a command starts it)",
            (true, true) => "running",
            (true, false) => "running, but it does not answer (`tablet restart --force`)",
        },
    );
    failed |= doctor_desktop();
    Ok(if failed { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// Every command and flag in the usage, from its `  tablet ...` lines.
    fn usage_words() -> Vec<String> {
        let mut words = vec![];
        for line in HELP.lines() {
            let Some(rest) = line.strip_prefix("  tablet ") else {
                continue;
            };
            let mut synopsis = rest.split("  ").next().unwrap_or_default().to_string();
            while let (Some(a), Some(b)) = (synopsis.find('<'), synopsis.find('>')) {
                if b < a {
                    break;
                }
                synopsis.replace_range(a..=b, "");
            }
            // A bare word in brackets stands for a value (`[profile]`).
            let mut inside = false;
            let mut word = String::new();
            for c in synopsis.chars().chain([' ']) {
                if c.is_ascii_lowercase() || c == '-' {
                    word.push(c);
                    continue;
                }
                let w = std::mem::take(&mut word);
                if !w.is_empty() && w != "--" && (!inside || w.starts_with('-')) {
                    words.push(w);
                }
                inside = match c {
                    '[' => true,
                    ']' => false,
                    _ => inside,
                };
            }
        }
        words
    }

    #[test]
    fn completions_and_man_page_know_every_command() {
        let words = usage_words();
        assert!(words.iter().any(|w| w == "need"));
        assert!(words.iter().any(|w| w == "--reason"));
        for (file, text) in [
            (
                "tablet.bash",
                include_str!("../../../packaging/completions/tablet.bash"),
            ),
            (
                "_tablet",
                include_str!("../../../packaging/completions/_tablet"),
            ),
            (
                "tablet.fish",
                include_str!("../../../packaging/completions/tablet.fish"),
            ),
            ("tablet.1", include_str!("../../../packaging/man/tablet.1")),
        ] {
            let mut text = text.replace("\\-", "-");
            for font in ["\\fB", "\\fI", "\\fP", "\\fR"] {
                text = text.replace(font, " ");
            }
            // fish writes `-l all` for `--all`.
            let has = |w: &str| match w.strip_prefix("--") {
                Some(long) if file == "tablet.fish" => text.contains(&format!("-l {long} ")),
                Some(_) => text
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                    .any(|x| x == w),
                None => text
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                    .any(|x| x == w),
            };
            for w in &words {
                assert!(has(w), "{file} does not mention `{w}`");
            }
        }
    }

    #[test]
    fn the_style_and_the_man_page_know_every_lamp() {
        let man = include_str!("../../../packaging/man/tablet.1").replace("\\-", "-");
        let css = include_str!("../../../packaging/examples/waybar-style.css");
        for lamp in [
            "off",
            "lan-ok",
            "wifi-ok",
            "held",
            "unchecked",
            "degraded",
            "portal",
            "down",
            "connecting",
            "signin",
            "asking",
            "stale",
            "failed",
            "dropped",
            "broken",
            "offline",
            "pulse",
        ] {
            let word = |text: &str| {
                text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                    .any(|w| w == lamp)
            };
            assert!(word(css), "waybar-style.css does not style `{lamp}`");
            assert!(word(&man), "tablet.1 does not mention `{lamp}`");
        }
    }

    fn parsed(command: &str, args: &[&str]) -> Result<Args, String> {
        parse(
            SPECS.iter().find(|x| x.names.contains(&command)).unwrap(),
            &s(args),
        )
    }

    #[test]
    fn help_and_mistakes_never_run_a_command() {
        for c in ["connect", "disconnect", "reconnect", "restart", "ack"] {
            assert!(parsed(c, &["--help"]).unwrap().help, "{c}");
            assert!(parsed(c, &["work", "-h"]).unwrap().help, "{c}");
            assert!(parsed(c, &["--version"]).is_err(), "{c}");
        }
        assert!(parsed("disconnect", &["--al"]).is_err());
        assert!(parsed("connect", &["work", "lab"]).is_err());
        assert!(parsed("status", &["--jsn"]).is_err());
        assert!(parsed("status", &["work"]).is_err());
        assert!(parsed("history", &["--count"]).is_err());
        assert!(run(&s(&["bogus"])).is_ok_and(|c| c == USAGE));
        assert!(run(&s(&["history", "--count", "abc"])).is_ok_and(|c| c == USAGE));
        assert!(run(&s(&["disconnect", "--all", "work"])).is_ok_and(|c| c == USAGE));
        assert!(run(&s(&["need", "work"])).is_ok_and(|c| c == USAGE));
    }

    #[test]
    fn command_arguments() {
        let a = parsed("disconnect", &["--all"]).unwrap();
        assert!(a.flag("--all") && a.positional.is_none());
        let a = parsed("connect", &["work"]).unwrap();
        assert_eq!(a.positional.as_deref(), Some("work"));
        let a = parsed("history", &["--count=5"]).unwrap();
        assert_eq!(a.value("--count"), Some("5"));
        let a = parsed("history", &["-n", "5"]).unwrap();
        assert_eq!(a.value("-n"), Some("5"));
    }

    #[test]
    fn every_command_has_help_and_a_spec() {
        for s in SPECS {
            assert!(
                help_for(s.names[0]).contains(s.names[0]),
                "{} is not in the usage",
                s.names[0]
            );
        }
        assert!(help_for("disconnect").contains("--all"));
        assert!(!help_for("connect").contains("--all"));
        assert!(help_for("need").contains("exit 75"));
        assert!(help_for("nothing").is_empty());
    }

    #[test]
    fn verdicts() {
        use tablet_core::checks::{Health, Probe, Report};
        let probe = |target: &str, ok: bool| Probe {
            target: target.into(),
            ok,
            ..Default::default()
        };
        let view = |r: Report| {
            let health = r.health();
            ProfileView {
                name: "work".into(),
                phase: Phase::Held,
                usable: match health {
                    Health::Failing => false,
                    Health::Dns => r.answered(),
                    _ => true,
                },
                health,
                checks: Some(r),
                ..Default::default()
            }
        };
        let held = |probes: Vec<Probe>| {
            view(Report {
                probes,
                device: "tun0".into(),
                ..Default::default()
            })
        };
        let say = |p: &ProfileView| verdict("wiki.corp.example.com", p, false, 0.0);
        let (text, code) = say(&held(vec![probe("wiki.corp.example.com", true)]));
        assert!(text.contains("look at the service") && code == 0, "{text}");
        // Its own probe failing is the service; all of them failing is not.
        let (text, code) = say(&held(vec![
            probe("git.corp.example.com:22", true),
            probe("wiki.corp.example.com", false),
        ]));
        assert!(text.contains("look at the service") && code == 0, "{text}");
        let (text, code) = say(&held(vec![probe("git.corp.example.com:22", false)]));
        assert!(text.contains("the VPN") && code == VPN_DOWN, "{text}");
        // What answers around the tunnel is no evidence for it.
        let mut around = probe("www.example.com", true);
        around.via = Some("wlan0".into());
        let (text, code) = say(&held(vec![around, probe("wiki.corp.example.com", false)]));
        assert!(text.contains("the VPN") && code == VPN_DOWN, "{text}");
        // DNS that is missing something is the VPN's, whether or not its
        // probes get by without it.
        for ok in [true, false] {
            let mut pr = probe("git.corp.example.com:22", ok);
            pr.lookup = !ok;
            let (text, code) = say(&view(Report {
                probes: vec![pr],
                device: "tun0".into(),
                dns_missing: vec!["zone corp.example.com".into()],
                ..Default::default()
            }));
            assert!(
                text.contains("zone corp.example.com") && code == VPN_DOWN,
                "{text}"
            );
        }
        // Nor is an answer nobody saw go through it.
        let mut blind = held(vec![probe("wiki.corp.example.com", true)]);
        blind.health = Health::Unchecked;
        let (text, code) = say(&blind);
        assert!(text.contains("cannot tell") && code == 0, "{text}");
        // No probes is no evidence.
        let (text, code) = say(&held(vec![]));
        assert!(text.contains("cannot confirm") && code == 0, "{text}");
        assert!(!text.contains("look at the service"));
        let off = ProfileView {
            name: "work".into(),
            ..Default::default()
        };
        assert_eq!(say(&off).1, VPN_DOWN);
        let (text, _) = verdict("wiki.corp.example.com", &off, true, 0.0);
        assert!(text.contains("no network"), "{text}");
    }

    #[test]
    fn how_a_connect_ends() {
        let p = |phase, usable| ProfileView {
            name: "work".into(),
            phase,
            usable,
            reason: Some("the server refused the sign-in".into()),
            ..Default::default()
        };
        assert_eq!(outcome(&p(Phase::Held, true)).unwrap().1, 0);
        for phase in [Phase::Failed, Phase::Dropped, Phase::Stale, Phase::Off] {
            let (text, code) = outcome(&p(phase, false)).unwrap();
            assert_eq!(code, VPN_DOWN);
            assert!(text.contains("refused the sign-in"), "{text}");
        }
        for phase in [Phase::Starting, Phase::SignIn, Phase::Held] {
            assert_eq!(outcome(&p(phase, false)), None, "{phase:?}");
        }
    }

    #[test]
    fn the_default_profile_is_the_daemons() {
        let mut s = Snapshot {
            config_error: Some("unknown field `zone`".into()),
            profiles: vec![ProfileView {
                name: "work".into(),
                default: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(default_of(&s).unwrap(), "work", "a typo changes nothing");
        s.profiles.clear();
        let e = default_of(&s).unwrap_err().to_string();
        assert!(e.contains("unknown field"), "{e}");
        s.config_error = None;
        assert!(
            default_of(&s)
                .unwrap_err()
                .to_string()
                .contains("no profiles yet")
        );
    }

    #[test]
    fn need_arguments() {
        assert_eq!(
            parse_need(&s(&["work", "--reason", "nexus", "--", "mvn", "verify"])).unwrap(),
            NeedArgs {
                profile: Some("work".into()),
                reason: "nexus".into(),
                timeout: 300,
                command: s(&["mvn", "verify"])
            }
        );
        assert_eq!(
            parse_need(&s(&["--timeout", "30", "--", "curl", "-s", "--", "x"])).unwrap(),
            NeedArgs {
                profile: None,
                reason: String::new(),
                timeout: 30,
                command: s(&["curl", "-s", "--", "x"])
            }
        );
        let n = parse_need(&s(&["--timeout=60", "--reason=a=b", "--", "x"])).unwrap();
        assert_eq!((n.timeout, n.reason.as_str()), (60, "a=b"));
        assert!(parse_need(&s(&["--timeout=soon", "--", "x"])).is_err());
        assert!(parse_need(&s(&["work"])).is_err());
        assert!(parse_need(&s(&["work", "--"])).is_err());
        assert!(parse_need(&s(&["--bogus", "--", "x"])).is_err());
        assert!(parse_need(&s(&["a", "b", "--", "x"])).is_err());
    }

    #[cfg(unix)]
    mod pty_tests {
        use super::*;
        use std::sync::Mutex;

        static PTY_LOCK: Mutex<()> = Mutex::new(());

        struct Fd(libc::c_int);
        impl Drop for Fd {
            fn drop(&mut self) {
                if self.0 >= 0 {
                    unsafe {
                        libc::close(self.0);
                    }
                }
            }
        }

        fn open_pty() -> (Fd, Fd) {
            let master = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
            assert!(master >= 0, "posix_openpt failed");
            let master = Fd(master);
            assert_eq!(unsafe { libc::grantpt(master.0) }, 0, "grantpt failed");
            assert_eq!(unsafe { libc::unlockpt(master.0) }, 0, "unlockpt failed");
            let name = unsafe { libc::ptsname(master.0) };
            assert!(!name.is_null(), "ptsname failed");
            let slave = unsafe { libc::open(name, libc::O_RDWR | libc::O_NOCTTY) };
            assert!(slave >= 0, "open slave failed");
            (master, Fd(slave))
        }

        fn get_lflag(fd: libc::c_int) -> libc::tcflag_t {
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            assert_eq!(unsafe { libc::tcgetattr(fd, &mut t) }, 0);
            t.c_lflag
        }

        fn wait_echo_off(fd: libc::c_int) {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                if (get_lflag(fd) & libc::ECHO) == 0 {
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            panic!("timed out waiting for ECHO to clear");
        }

        #[test]
        fn read_passphrase_hides_echo_and_restores_it() {
            let _lock = PTY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let (master, slave) = open_pty();
            assert_ne!(get_lflag(slave.0) & libc::ECHO, 0);
            let master_fd = master.0;
            let slave_fd = slave.0;
            let writer = std::thread::spawn(move || {
                wait_echo_off(slave_fd);
                let data = b"hunter2\n";
                let n = unsafe { libc::write(master_fd, data.as_ptr().cast(), data.len()) };
                assert_eq!(n, data.len() as isize);
            });
            let got = tty::read_passphrase_from_fd(slave.0, "");
            writer.join().unwrap();
            match got {
                Passphrase::Entered(Some(s)) => assert_eq!(s.as_str(), "hunter2"),
                Passphrase::Entered(None) => panic!("expected passphrase"),
                Passphrase::Interrupted(sig) => panic!("unexpected signal {sig}"),
            }
            assert_ne!(get_lflag(slave.0) & libc::ECHO, 0);
            let mut pfd = libc::pollfd {
                fd: master.0,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pfd, 1, 20) };
            assert_eq!(rc, 0, "passphrase must not be echoed back to master");
        }

        #[test]
        fn read_passphrase_restores_echo_on_sigint() {
            let _lock = PTY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let (master, slave) = open_pty();
            assert_ne!(get_lflag(slave.0) & libc::ECHO, 0);
            let master_fd = master.0;
            let slave_fd = slave.0;
            let killer = std::thread::spawn(move || {
                wait_echo_off(slave_fd);
                let partial = b"part";
                let _ = unsafe { libc::write(master_fd, partial.as_ptr().cast(), partial.len()) };
                std::thread::sleep(Duration::from_millis(10));
                assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGINT) }, 0);
            });
            let got = tty::read_passphrase_from_fd(slave.0, "");
            killer.join().unwrap();
            assert!(matches!(got, Passphrase::Interrupted(libc::SIGINT)));
            assert_ne!(get_lflag(slave.0) & libc::ECHO, 0);
        }
    }
}
