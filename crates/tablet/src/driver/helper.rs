//! Tablet's root helper on macOS: openvpn needs root there to open its
//! tunnel, and Tablet runs as you. `sudo tablet helper install` copies the
//! binary to `/Library/PrivilegedHelperTools` and has launchd run
//! `tablet helper serve` as root; the driver asks it to start openvpn over
//! a Unix socket.
//!
//! The helper trusts nothing it is sent. It takes a profile, a port and a
//! password, never openvpn's arguments, and starts openvpn only for a
//! profile owned by whoever asked and that nobody else can write, with only
//! directives known to run no program, load no library and open no file of
//! the profile's choosing. openvpn reads root's own copy of what was
//! checked, so a later edit changes nothing, and `--script-security 1`
//! comes after it.

use anyhow::{Result, bail};

/// Where the helper listens.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const SOCKET: &str = "/var/run/tablet-helper.sock";

/// Directives a profile may carry into a root openvpn, whatever their
/// arguments. A list of what is safe, not of what isn't: openvpn keeps
/// growing ways to run a program, load a library or open a file, and one
/// this list hasn't heard of must not pass. Those with a safe form and an
/// unsafe one are in [`safe`].
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const ALLOWED: &[&str] = &[
    // The connection.
    "client",
    "pull",
    "tls-client",
    "remote",
    "remote-random",
    "remote-random-hostname",
    "resolv-retry",
    "proto",
    "proto-force",
    "port",
    "lport",
    "rport",
    "local",
    "bind",
    "bind-dev",
    "nobind",
    "multihome",
    "float",
    "connect-retry",
    "connect-retry-max",
    "connect-timeout",
    "server-poll-timeout",
    "explicit-exit-notify",
    "http-proxy-option",
    "http-proxy-retry",
    "socks-proxy-retry",
    "keepalive",
    "ping",
    "ping-exit",
    "ping-restart",
    "ping-timer-rem",
    "inactive",
    "session-timeout",
    "persist-key",
    "persist-tun",
    "persist-local-ip",
    "persist-remote-ip",
    // The sign-in and the encryption.
    "auth",
    "auth-nocache",
    "auth-retry",
    "auth-token",
    "auth-token-user",
    "static-challenge",
    "push-peer-info",
    "allow-deprecated-insecure-static-crypto",
    "cipher",
    "data-ciphers",
    "data-ciphers-fallback",
    "ncp-ciphers",
    "ncp-disable",
    "keysize",
    "key-direction",
    "key-method",
    "ecdh-curve",
    "hand-window",
    "tran-window",
    "reneg-bytes",
    "reneg-pkts",
    "reneg-sec",
    "replay-window",
    "mute-replay-warnings",
    "no-replay",
    "ns-cert-type",
    "peer-fingerprint",
    "remote-cert-eku",
    "remote-cert-ku",
    "remote-cert-tls",
    "tls-cert-profile",
    "tls-cipher",
    "tls-ciphersuites",
    "tls-exit",
    "tls-groups",
    "tls-timeout",
    "tls-version-max",
    "tls-version-min",
    "verify-hash",
    "verify-x509-name",
    "x509-username-field",
    // The tunnel, its routes and its DNS.
    "dev-type",
    "topology",
    "ifconfig",
    "ifconfig-ipv6",
    "ifconfig-noexec",
    "ifconfig-nowarn",
    "lladdr",
    "allow-pull-fqdn",
    "allow-recursive-routing",
    "block-ipv6",
    "block-outside-dns",
    "dhcp-option",
    "dhcp-release",
    "dhcp-renew",
    "dns",
    "ip-win32",
    "pull-filter",
    "redirect-gateway",
    "redirect-private",
    "register-dns",
    "route",
    "route-delay",
    "route-gateway",
    "route-ipv6",
    "route-ipv6-gateway",
    "route-method",
    "route-metric",
    "route-noexec",
    "route-nopull",
    "tap-sleep",
    "windows-driver",
    // How it runs.
    "allow-compression",
    "comp-lzo",
    "comp-noadapt",
    "compat-mode",
    "compress",
    "disable-dco",
    "disable-occ",
    "echo",
    "fast-io",
    "fragment",
    "group",
    "ignore-unknown-option",
    "link-mtu",
    "mark",
    "max-routes",
    "mlock",
    "mssfix",
    "mtu-disc",
    "mtu-test",
    "mute",
    "opt-verify",
    "passtos",
    "rcvbuf",
    "remap-usr1",
    "shaper",
    "sndbuf",
    "socket-flags",
    "tcp-nodelay",
    "tun-ipv6",
    "tun-mtu",
    "tun-mtu-extra",
    "tun-mtu-max",
    "txqueuelen",
    "user",
    "verb",
];

/// What a profile may carry between `<tag>` and `</tag>`. As a directive
/// each of these names a file, which root would read.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const INLINE: &[&str] = &[
    "auth-user-pass",
    "ca",
    "cert",
    "crl-verify",
    "dh",
    "extra-certs",
    "http-proxy-user-pass",
    "key",
    "peer-fingerprint",
    "pkcs12",
    "secret",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "verify-hash",
];

/// What a profile may put in the environment of the `ifconfig` and `route`
/// openvpn runs, besides `UV_*`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const ENV: &[&str] = &[
    "ALLOW_PASSWORD_SAVE",
    "CLIENT_CERT",
    "FORWARD_COMPATIBLE",
    "FRIENDLY_NAME",
    "GENERIC_CONFIG",
    "PUSH_PEER_INFO",
];

/// openvpn cuts a line longer than 255 bytes in two inside a block, where
/// the second half would be a directive of its own.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const LONGEST: usize = 250;

/// This directive, with these arguments, may run as root.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn safe(name: &str, args: &[&str]) -> bool {
    // openvpn splits `"a""b"` in two: with quotes, the words counted here
    // are not the ones it sees.
    let plain = !args.iter().any(|a| a.contains(['"', '\'', '\\']));
    match name {
        // Bare, it asks Tablet; with a file, root would read that file.
        "auth-user-pass" => args.is_empty(),
        // A device's name, never a path under /dev.
        "dev" => args.len() == 1 && args[0].bytes().all(|b| b.is_ascii_alphanumeric()),
        // The third word is a file with the proxy's sign-in.
        "http-proxy" => plain && (args.len() < 3 || matches!(args[2], "auto" | "auto-nct")),
        "socks-proxy" => plain && args.len() < 3,
        "setenv" => args
            .first()
            .is_some_and(|n| n.starts_with("UV_") || ENV.contains(n)),
        _ => ALLOWED.contains(&name),
    }
}

/// Why a profile can't run under the helper, or Ok. It reads lines the way
/// openvpn does (tried against 2.7.10), and refuses any that openvpn could
/// read another way.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn check_profile(text: &str) -> Result<()> {
    let mut block: Option<&str> = None;
    let mut connection = false;
    for raw in text.strip_prefix('\u{feff}').unwrap_or(text).split('\n') {
        if raw
            .bytes()
            .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\r'))
        {
            bail!("the profile has a control character in it");
        }
        let line = raw.trim_ascii();
        if let Some(tag) = block {
            // Key material has no `<`, so any other one is an end that only
            // openvpn would see.
            if line.strip_prefix("</").and_then(|l| l.strip_suffix('>')) == Some(tag) {
                block = None;
            } else if line.contains('<') {
                bail!("the profile's <{tag}> has a `<` in it");
            }
            continue;
        }
        if raw.len() > LONGEST {
            bail!("the profile has a line longer than openvpn reads");
        }
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('<') {
            let tag = line.strip_prefix('<').and_then(|l| l.strip_suffix('>'));
            match tag {
                Some("connection") if !connection => connection = true,
                Some("/connection") if connection => connection = false,
                Some(t) if INLINE.contains(&t) => block = Some(t),
                _ => bail!("the profile has a `{line}`, which Tablet's helper won't run as root"),
            }
            continue;
        }
        let mut words = line
            .split_ascii_whitespace()
            .take_while(|w| !w.starts_with(['#', ';']));
        let first = words.next().unwrap_or_default();
        let mut name = first.strip_prefix("--").unwrap_or(first);
        let mut args: Vec<&str> = words.collect();
        // `setenv opt x` is `x`, for an openvpn that may not know it.
        if name == "setenv" && args.len() > 1 && args[0] == "opt" {
            name = args[1];
            args.drain(..2);
        }
        if safe(name, &args) {
            continue;
        }
        if INLINE.contains(&name) {
            bail!(
                "the profile reads `{name}` from a file; put it inline (<{name}>...</{name}>) for the helper"
            );
        }
        bail!("the profile sets `{name}`, which Tablet's helper won't run as root");
    }
    Ok(())
}

/// The most a profile may hold.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const PROFILE_MAX: u64 = 1024 * 1024;

/// The text of a profile that is `uid`'s and that nobody else can write. The
/// file that is looked at is the one that is read, whatever its path leads to
/// by then.
#[cfg(unix)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn read_own(path: &std::path::Path, uid: u32) -> Result<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        // A pipe would hold up the helper.
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if meta.uid() != uid {
        bail!("{} is not yours", path.display());
    }
    if !meta.is_file() || meta.len() > PROFILE_MAX {
        bail!("{} is not a profile", path.display());
    }
    if meta.mode() & 0o022 != 0 {
        bail!("{} can be written by others", path.display());
    }
    let mut text = String::new();
    f.by_ref().take(PROFILE_MAX).read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(target_os = "macos")]
pub use mac::{ask_start, install, serve};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use anyhow::{Context, anyhow};
    use serde::{Deserialize, Serialize};
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    const INSTALLED: &str = "/Library/PrivilegedHelperTools/tablet-helper";
    const PLIST: &str = "/Library/LaunchDaemons/com.lamproom.tablet.helper.plist";
    const RUN_DIR: &str = "/var/run/tablet-helper";

    #[derive(Serialize, Deserialize)]
    struct Ask {
        ovpn: String,
        port: u16,
        password: String,
    }

    #[derive(Serialize, Deserialize)]
    struct Answer {
        ok: bool,
        error: String,
    }

    /// From the driver: start openvpn for `ovpn` with its management
    /// interface on `port`, signed in with `password`.
    pub fn ask_start(ovpn: &Path, port: u16, password: &str) -> Result<()> {
        let mut s = UnixStream::connect(SOCKET)
            .context("Tablet's helper is not running (`sudo tablet helper install`)")?;
        let ask = Ask {
            ovpn: ovpn.to_string_lossy().into_owned(),
            port,
            password: password.into(),
        };
        writeln!(s, "{}", serde_json::to_string(&ask)?)?;
        let mut line = String::new();
        BufReader::new(s).read_line(&mut line)?;
        let a: Answer = serde_json::from_str(&line).context("the helper's answer")?;
        if a.ok { Ok(()) } else { Err(anyhow!(a.error)) }
    }

    fn openvpn() -> Option<PathBuf> {
        [
            "/opt/homebrew/sbin/openvpn",
            "/usr/local/sbin/openvpn",
            "/opt/local/sbin/openvpn",
        ]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
    }

    fn handle(s: UnixStream) -> Result<()> {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: getpeereid writes the two ids of the connected peer.
        if unsafe { libc::getpeereid(std::os::fd::AsRawFd::as_raw_fd(&s), &mut uid, &mut gid) } != 0
        {
            bail!("can't tell who is asking");
        }
        // Anyone may connect: not for ever, and not with more than an ask.
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut line = String::new();
        BufReader::new(s.take(64 * 1024)).read_line(&mut line)?;
        let ask: Ask = serde_json::from_str(&line)?;
        let profile = read_own(Path::new(&ask.ovpn), uid)?;
        check_profile(&profile)?;
        if ask.port < 1024
            || ask.password.len() < 32
            || !ask.password.bytes().all(|b| b.is_ascii_hexdigit())
        {
            bail!("a bad port or password");
        }
        let prog =
            openvpn().ok_or_else(|| anyhow!("openvpn is not installed (brew install openvpn)"))?;
        std::fs::create_dir_all(RUN_DIR)?;
        std::fs::set_permissions(RUN_DIR, std::fs::Permissions::from_mode(0o700))?;
        static ASKED: AtomicU32 = AtomicU32::new(0);
        let n = ASKED.fetch_add(1, Ordering::Relaxed);
        let file = |what: &str| Path::new(RUN_DIR).join(format!("{}-{n}.{what}", ask.port));
        let (pw, ovpn) = (file("pw"), file("ovpn"));
        put(&pw, &format!("{}\n", ask.password))?;
        put(&ovpn, &profile)?;
        let mut args = crate::driver::management::openvpn_args(&ovpn, ask.port, &pw);
        // After the profile, so nothing in it can raise it.
        args.extend(["--script-security".into(), "1".into()]);
        let mut child = std::process::Command::new(prog)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        // Its files are read again when it restarts itself, so they stay as
        // long as it does.
        std::thread::spawn(move || {
            let _ = child.wait();
            let _ = std::fs::remove_file(pw);
            let _ = std::fs::remove_file(ovpn);
        });
        Ok(())
    }

    /// Writes a file only root can read.
    fn put(path: &Path, text: &str) -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        Ok(f.write_all(text.as_bytes())?)
    }

    /// `tablet helper serve`, as root under launchd.
    pub fn serve() -> Result<i32> {
        let _ = std::fs::remove_file(SOCKET);
        let l = UnixListener::bind(SOCKET)?;
        std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o666))?;
        for s in l.incoming().flatten() {
            // One that says nothing holds up nobody else.
            std::thread::spawn(move || answer(s));
        }
        Ok(0)
    }

    fn answer(s: UnixStream) {
        let Ok(mut w) = s.try_clone() else { return };
        let answer = match handle(s) {
            Ok(()) => Answer {
                ok: true,
                error: String::new(),
            },
            Err(e) => Answer {
                ok: false,
                error: format!("{e:#}"),
            },
        };
        if let Ok(a) = serde_json::to_string(&answer) {
            let _ = writeln!(w, "{a}");
        }
    }

    /// `sudo tablet helper install`: a root-owned copy of this binary, run
    /// by launchd.
    pub fn install() -> Result<i32> {
        // SAFETY: geteuid only reads.
        if unsafe { libc::geteuid() } != 0 {
            bail!("run it with sudo: `sudo tablet helper install`");
        }
        let exe = std::env::current_exe()?;
        std::fs::create_dir_all("/Library/PrivilegedHelperTools")?;
        // A new file in the old one's place: macOS remembers the signature of
        // one that has run, and kills it when its contents are others.
        let new = format!("{INSTALLED}.new");
        let _ = std::fs::remove_file(&new);
        // Not `fs::copy`: on macOS root's copy still belongs to whoever has
        // the original, and they could change what root runs.
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&new)?;
        std::io::copy(&mut std::fs::File::open(&exe)?, &mut to)?;
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&new, INSTALLED)?;
        let plist = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.lamproom.tablet.helper</string>
  <key>ProgramArguments</key><array><string>{INSTALLED}</string><string>helper</string><string>serve</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
"#
        );
        std::fs::write(PLIST, plist)?;
        let _ = std::process::Command::new("launchctl")
            .args(["bootout", "system", PLIST])
            .status();
        let ok = std::process::Command::new("launchctl")
            .args(["bootstrap", "system", PLIST])
            .status()?;
        if !ok.success() {
            bail!("launchctl bootstrap failed");
        }
        println!("installed Tablet's helper ({INSTALLED})");
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_everyday_profile_runs() {
        let p = "\u{feff}# from the portal\r\nclient\r\ndev tun\r\nproto udp\r\n\
            remote vpn.example.com 1194\r\nremote-cert-tls server\r\n\
            verify-x509-name \"CN=vpn.example.com\" subject\r\n\
            auth-user-pass # ask\r\nauth-retry none\r\nsetenv CLIENT_CERT 0\r\n\
            setenv opt tls-version-min 1.2\r\nhttp-proxy proxy.example.com 3128 auto\r\n\
            <connection>\r\nremote vpn.example.com 443 tcp\r\n</connection>\r\n\
            <ca>\r\n-----BEGIN CERTIFICATE-----\r\nup /evil\r\n</ca>\r\n\
            key-direction 1\r\n<tls-auth>\r\n0a1b\r\n</tls-auth>\r\n\
            tun-ipv6\r\nmax-routes 200\r\nremap-usr1 SIGTERM\r\n";
        check_profile(p).unwrap();
    }

    /// Each of these got a library, a program or a file past a list of what
    /// was refused; those with `plugin` were loaded by openvpn 2.7.10.
    #[test]
    fn nothing_a_profile_names_is_run_loaded_or_read_as_root() {
        let long = "x".repeat(255);
        for bad in [
            "up /tmp/x.sh",
            "  plugin /tmp/x.so",
            "--script-security 2",
            "\"plugin\" /tmp/x.so",
            "plu\\gin /tmp/x.so",
            "setenv opt plugin /tmp/x.so",
            "verb 3\0\nplugin /tmp/x.so",
            "engine /tmp/x.so",
            "providers /tmp/x",
            "pkcs11-providers /tmp/x.so",
            "dns-updown /tmp/x.sh",
            "setenv DYLD_INSERT_LIBRARIES /tmp/x.dylib",
            "tls-export-cert /etc",
            "replay-persist /etc/x",
            "config other.ovpn",
            "ca /etc/master.passwd",
            "auth-user-pass /var/root/pw",
            "http-proxy 127.0.0.1 9 /var/root/pw",
            "http-proxy \"127.0.0.1\"\"9\"\"/var/root/pw\"",
            "socks-proxy 127.0.0.1 9 /var/root/pw",
            "dev ../etc/x",
            "<plugin>\n/tmp/x.so\n</plugin>",
            "<ca> x\nplugin /tmp/x.so\n</ca>",
            "<connection>\nhttp-proxy 127.0.0.1 9 /var/root/pw\n</connection>",
            &format!("<ca>\n{long}</ca>\nplugin /tmp/x.so\n<cert>\n</cert>"),
            &format!("<connection>\n#{long}plugin /tmp/x.so\n</connection>"),
        ] {
            assert!(check_profile(&format!("client\n{bad}\n")).is_err(), "{bad}");
            assert!(
                check_profile(&format!("\u{feff}{bad}\n")).is_err(),
                "first: {bad}"
            );
        }
        check_profile("# up /tmp/x.sh\n; plugin x\n").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn only_a_profile_that_is_the_asker_s_alone_is_read() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("tb-helper-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("work.ovpn");
        std::fs::write(&p, "client\n").unwrap();
        let mode = |m| std::fs::set_permissions(&p, PermissionsExt::from_mode(m)).unwrap();
        mode(0o600);
        let uid = std::fs::metadata(&p).unwrap().uid();
        assert_eq!(read_own(&p, uid).unwrap(), "client\n");
        assert!(read_own(&p, uid + 1).is_err(), "somebody else's");
        mode(0o620);
        assert!(read_own(&p, uid).is_err(), "others write it");
        assert!(read_own(&dir, uid).is_err(), "not a file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
