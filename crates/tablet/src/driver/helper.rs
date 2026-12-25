//! Tablet's root helper on macOS: openvpn needs root there to open its
//! tunnel, and Tablet runs as you. `sudo tablet helper install` copies the
//! binary to `/Library/PrivilegedHelperTools` and has launchd run
//! `tablet helper serve` as root; the driver asks it to start openvpn over
//! a Unix socket.
//!
//! The helper trusts nothing it is sent. It takes a profile, a port and a
//! password, never openvpn's arguments, and starts openvpn only for a
//! profile owned by whoever asked and that nobody else can write, with no
//! directive that would run a program or load a library as root, and with
//! `--script-security 1` after it so a later edit can't add one.

use anyhow::{Result, bail};

/// Where the helper listens.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const SOCKET: &str = "/var/run/tablet-helper.sock";

/// Directives a profile may not carry into a root openvpn: each runs a
/// program, loads a library, or points root at a file of its choosing.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const REFUSED: &[&str] = &[
    "plugin",
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "tls-crypt-v2-verify",
    "auth-user-pass-verify",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "script-security",
    "management",
    "config",
    "cd",
    "chroot",
    "daemon",
    "log",
    "log-append",
    "writepid",
    "status",
    "askpass",
    "iproute",
    "dev-node",
    "setenv-safe",
];

/// Why a profile can't run under the helper, or Ok. Inline `<ca>`,
/// `<cert>`, `<key>` and `<tls-crypt>` blocks are fine; their file forms
/// are refused too, so root never reads a file you named.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn check_profile(text: &str) -> Result<()> {
    let mut inline = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("</") {
            inline = false;
            continue;
        }
        if line.starts_with('<') {
            inline = true;
            continue;
        }
        if inline || line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let word = line.split_whitespace().next().unwrap_or_default();
        let word = word.trim_start_matches("--").to_ascii_lowercase();
        if REFUSED.contains(&word.as_str()) {
            bail!("the profile sets `{word}`, which Tablet's helper won't run as root");
        }
        // Bare, it asks Tablet; with a file, root would read that file.
        if word == "auth-user-pass" && line.split_whitespace().nth(1).is_some() {
            bail!(
                "the profile reads `auth-user-pass` from a file, which Tablet's helper won't do as root"
            );
        }
        let file_forms = [
            "ca",
            "cert",
            "key",
            "tls-auth",
            "tls-crypt",
            "pkcs12",
            "secret",
            "crl-verify",
            "dh",
            "extra-certs",
        ];
        if file_forms.contains(&word.as_str()) {
            bail!(
                "the profile reads `{word}` from a file; put it inline (<{word}>...</{word}>) for the helper"
            );
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub use mac::{ask_start, install, serve};

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use anyhow::{Context, anyhow};
    use serde::{Deserialize, Serialize};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};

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
        let mut line = String::new();
        BufReader::new(s.try_clone()?).read_line(&mut line)?;
        let ask: Ask = serde_json::from_str(&line)?;
        let ovpn = std::fs::canonicalize(&ask.ovpn)?;
        let meta = std::fs::metadata(&ovpn)?;
        if meta.uid() != uid {
            bail!("{} is not yours", ovpn.display());
        }
        if meta.mode() & 0o022 != 0 {
            bail!("{} can be written by others", ovpn.display());
        }
        check_profile(&std::fs::read_to_string(&ovpn)?)?;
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
        let pw = Path::new(RUN_DIR).join(format!("{}.pw", ask.port));
        std::fs::write(&pw, format!("{}\n", ask.password))?;
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600))?;
        let mut args = crate::driver::management::openvpn_args(&ovpn, ask.port, &pw);
        // After the profile, so nothing in it can raise it.
        args.extend(["--script-security".into(), "1".into()]);
        std::process::Command::new(prog)
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()?;
        Ok(())
    }

    /// `tablet helper serve`, as root under launchd.
    pub fn serve() -> Result<i32> {
        let _ = std::fs::remove_file(SOCKET);
        let l = UnixListener::bind(SOCKET)?;
        std::fs::set_permissions(SOCKET, std::fs::Permissions::from_mode(0o666))?;
        for s in l.incoming().flatten() {
            let mut w = s.try_clone()?;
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
            let _ = writeln!(w, "{}", serde_json::to_string(&answer)?);
        }
        Ok(0)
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
        std::fs::copy(&exe, INSTALLED)?;
        std::fs::set_permissions(INSTALLED, std::fs::Permissions::from_mode(0o755))?;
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
    fn a_plain_profile_with_inline_keys_runs() {
        let p = "client\ndev tun\nremote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nup /evil\n</ca>\nauth-retry none\n";
        assert!(check_profile(p).is_ok(), "inside an inline block is data");
    }

    #[test]
    fn anything_that_runs_as_root_is_refused() {
        for bad in [
            "up /tmp/x.sh",
            "  plugin /tmp/x.so",
            "--script-security 2",
            "ca /etc/master.passwd",
            "auth-user-pass /var/root/pw",
            "config other.ovpn",
        ] {
            let p = format!("client\n{bad}\n");
            assert!(check_profile(&p).is_err(), "{bad}");
        }
        assert!(
            check_profile("# up /tmp/x.sh\n; plugin x\n").is_ok(),
            "comments"
        );
        assert!(
            check_profile("auth-user-pass\n").is_ok(),
            "bare, it asks Tablet"
        );
    }
}
