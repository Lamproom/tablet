//! The OpenVPN interactive service on Windows (`openvpnserv`, installed
//! with OpenVPN 2.4 and later): a client writes its startup message to the
//! service's pipe and the service starts openvpn with the rights to set
//! routes and DNS, without the user being an administrator. It is how
//! OpenVPN GUI starts its connections.
//!
//! The message is three NUL-terminated UTF-16 strings: the working
//! directory, openvpn's command line, and what to pass on its stdin. The
//! service answers with `0x<error>\n0x<pid or detail>\n<text>`, also in
//! UTF-16. A config outside OpenVPN's config folders runs only for members
//! of "OpenVPN Administrators"; the service says so in its answer.

#[cfg(windows)]
use anyhow::Context;
use anyhow::{Result, bail};
#[cfg(windows)]
use std::io::{Read, Write};

#[cfg_attr(not(windows), allow(dead_code))]
pub const PIPE: &str = r"\\.\pipe\openvpn\service";

/// One argument quoted for a Windows command line (the rules
/// `CommandLineToArgvW` reads back).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::from('"');
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', slashes));
                out.push(c);
                slashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', slashes * 2));
    out.push('"');
    out
}

/// The startup message for openvpn with `args`, run in `workdir`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn message(workdir: &str, args: &[String]) -> Vec<u8> {
    let line = args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ");
    let mut wide: Vec<u16> = vec![];
    for part in [workdir, line.as_str(), ""] {
        wide.extend(part.encode_utf16());
        wide.push(0);
    }
    wide.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// The service's answer: Ok(pid) or the error it gave.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn answer(bytes: &[u8]) -> Result<u32> {
    let wide: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let text = String::from_utf16_lossy(&wide);
    let text = text.trim_end_matches('\0');
    let mut parts = text.splitn(3, '\n');
    let hex = |s: Option<&str>| {
        s.map(str::trim)
            .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
    };
    let err = hex(parts.next());
    let pid = hex(parts.next());
    let said = parts.next().unwrap_or_default().trim().to_string();
    match (err, pid) {
        (Some(0), Some(pid)) => Ok(pid),
        (Some(e), _) => bail!("the OpenVPN service refused (0x{e:08x}): {said}"),
        _ => bail!("the OpenVPN service answered something Tablet can't read: {text}"),
    }
}

/// Starts openvpn with `args` through the service.
#[cfg(windows)]
pub fn start(args: &[String]) -> Result<()> {
    let ovpn = args
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| args.get(i + 1))
        .context("no --config")?;
    let workdir = std::path::Path::new(ovpn)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut pipe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE)
        .context("the OpenVPN interactive service is not running")?;
    pipe.write_all(&message(&workdir, args))?;
    let mut buf = vec![0u8; 4096];
    let n = pipe
        .read(&mut buf)
        .context("reading the OpenVPN service's answer")?;
    answer(&buf[..n]).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_reads_back_as_windows_reads_it() {
        assert_eq!(quote("plain"), "plain");
        assert_eq!(
            quote(r"C:\Users\me\My VPN\work.ovpn"),
            r#""C:\Users\me\My VPN\work.ovpn""#
        );
        assert_eq!(quote(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote(""), r#""""#);
    }

    #[test]
    fn the_message_is_three_wide_strings() {
        let m = message(r"C:\vpn", &["--config".into(), "a b.ovpn".into()]);
        let wide: Vec<u16> = m
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let text = String::from_utf16(&wide).unwrap();
        assert_eq!(text, "C:\\vpn\0--config \"a b.ovpn\"\0\0");
    }

    #[test]
    fn answers_read() {
        let wide =
            |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(|w| w.to_le_bytes()).collect() };
        assert_eq!(
            answer(&wide("0x00000000\n0x00001a2b\nProcess ID")).unwrap(),
            0x1a2b
        );
        let e = answer(&wide(
            "0x20000000\n0x00000000\nconfig not in the config dir",
        ))
        .unwrap_err();
        assert!(format!("{e}").contains("config not in the config dir"));
    }
}
