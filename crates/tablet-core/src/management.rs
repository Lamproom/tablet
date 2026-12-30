//! openvpn 2.x's management interface, as plain data: what each line it
//! sends means, and the session that adds up to. Windows and macOS drive
//! the community openvpn this way (`docs/design.md`, "Drivers"); the
//! socket and the process are the driver's.
//!
//! The interface is a line protocol on a TCP port: replies start with
//! `SUCCESS:` or `ERROR:`, and anything openvpn says unasked starts with
//! `>` and a word (`>STATE:`, `>BYTECOUNT:`, `>INFOMSG:`, ...). Tablet turns
//! what it hears into openvpn3's status codes, so the rest of Tablet reads
//! one kind of session whatever drives it.

use crate::openvpn::{Session, Status, major, minor};
use std::collections::BTreeMap;

/// One line from the management interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// The interface asks for its password (`ENTER PASSWORD:`, sent
    /// without a newline).
    Password,
    /// A state change, or the reply to `state`.
    State(State),
    /// Bytes in and out of the tunnel so far.
    Bytes(i64, i64),
    /// The web sign-in page.
    WebAuth(String),
    /// openvpn waits on `hold release` before it starts.
    Hold,
    /// The server refused the credentials.
    AuthFailed(String),
    /// It needs a username and password Tablet does not have.
    NeedsCredentials,
    /// openvpn is about to exit on an error.
    Fatal(String),
    /// `SUCCESS: ...`
    Ok(String),
    /// `ERROR: ...`
    Error(String),
    /// Anything else (`>LOG:`, `>INFO:`, the end of a multi-line reply).
    Other,
}

/// openvpn's `>STATE:` line: `time,name,detail,local_ip,remote_ip,
/// remote_port,local_addr,local_port,local_ipv6`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    pub time: i64,
    /// CONNECTING, WAIT, AUTH, GET_CONFIG, ASSIGN_IP, ADD_ROUTES, CONNECTED,
    /// RECONNECTING, EXITING, RESOLVE, TCP_CONNECT, AUTH_PENDING.
    pub name: String,
    /// The reason or result: `SUCCESS`, `ping-restart`, `auth-failure`,
    /// `SIGTERM`.
    pub detail: String,
    pub local_ip: String,
    pub remote_ip: String,
    pub remote_port: u32,
}

impl State {
    fn parse(s: &str) -> State {
        let f: Vec<&str> = s.split(',').collect();
        let get = |i: usize| f.get(i).map(|v| v.trim().to_string()).unwrap_or_default();
        State {
            time: get(0).parse().unwrap_or_default(),
            name: get(1),
            detail: get(2),
            local_ip: get(3),
            remote_ip: get(4),
            remote_port: get(5).parse().unwrap_or_default(),
        }
    }

    /// The openvpn3 status this state amounts to.
    pub fn status(&self) -> Status {
        use minor::*;
        let (maj, min) = match self.name.as_str() {
            "CONNECTED" => (major::CONNECTION, CONN_CONNECTED),
            "RECONNECTING" => (major::CONNECTION, CONN_RECONNECTING),
            "AUTH_PENDING" => (major::SESSION, SESS_AUTH_URL),
            "EXITING" => match self.detail.as_str() {
                "auth-failure" => (major::CONNECTION, CONN_AUTH_FAILED),
                // Asked to stop (SIGTERM from Tablet, or the person).
                "SIGTERM" | "SIGINT" | "exit-with-notification" => {
                    (major::CONNECTION, CONN_DISCONNECTED)
                }
                _ => (major::CONNECTION, CONN_FAILED),
            },
            _ => (major::CONNECTION, CONN_CONNECTING),
        };
        let message = match self.name.as_str() {
            "CONNECTED" | "CONNECTING" => String::new(),
            _ if self.detail.is_empty() => self.name.to_ascii_lowercase(),
            _ => self.detail.clone(),
        };
        Status {
            major: maj,
            minor: min,
            message,
        }
    }
}

/// What one line says. Lines come without their line ending.
pub fn parse(line: &str) -> Line {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.starts_with("ENTER PASSWORD:") {
        return Line::Password;
    }
    if let Some(r) = line.strip_prefix("SUCCESS:") {
        return Line::Ok(r.trim().to_string());
    }
    if let Some(r) = line.strip_prefix("ERROR:") {
        return Line::Error(r.trim().to_string());
    }
    // The reply to `state` is the same fields without the `>STATE:`.
    let looks_like_state = |s: &str| {
        let mut f = s.split(',');
        f.next()
            .is_some_and(|t| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()))
            && f.next().is_some_and(|n| {
                !n.is_empty() && n.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            })
    };
    let Some(rest) = line.strip_prefix('>') else {
        return if looks_like_state(line) {
            Line::State(State::parse(line))
        } else {
            Line::Other
        };
    };
    let (kind, body) = rest.split_once(':').unwrap_or((rest, ""));
    match kind {
        "STATE" => Line::State(State::parse(body)),
        "BYTECOUNT" => {
            let (i, o) = body.split_once(',').unwrap_or((body, "0"));
            Line::Bytes(
                i.trim().parse().unwrap_or_default(),
                o.trim().parse().unwrap_or_default(),
            )
        }
        "INFOMSG" => {
            // WEB_AUTH:<flags>:<url> and the older OPEN_URL:<url>.
            if let Some(r) = body.strip_prefix("WEB_AUTH:") {
                let url = r.split_once(':').map(|(_, u)| u).unwrap_or(r);
                if let Some(u) = crate::openvpn::find_url(url) {
                    return Line::WebAuth(u);
                }
            }
            if let Some(r) = body.strip_prefix("OPEN_URL:")
                && let Some(u) = crate::openvpn::find_url(r)
            {
                return Line::WebAuth(u);
            }
            Line::Other
        }
        "HOLD" => Line::Hold,
        "PASSWORD" => {
            if body.starts_with("Verification Failed") {
                Line::AuthFailed(body.trim().to_string())
            } else if body.starts_with("Need") {
                Line::NeedsCredentials
            } else {
                Line::Other
            }
        }
        "FATAL" => Line::Fatal(body.trim().to_string()),
        _ => Line::Other,
    }
}

/// A session as its management interface has told it so far.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Live {
    pub status: Status,
    pub bytes_in: i64,
    pub bytes_out: i64,
    /// Sign-ins the server refused.
    pub auth_failed: i64,
    pub reconnects: i64,
    pub remote: Option<(String, u32)>,
    /// The web sign-in page, while it is waited on.
    pub url: Option<String>,
}

impl Live {
    pub fn new() -> Live {
        Live {
            status: Status {
                major: major::SESSION,
                minor: minor::SESS_NEW,
                message: String::new(),
            },
            ..Default::default()
        }
    }

    /// Take in one line. True when what the session shows changed.
    pub fn take(&mut self, line: &Line) -> bool {
        let before = self.clone();
        match line {
            Line::State(s) => {
                if s.name == "RECONNECTING" && self.status.minor != minor::CONN_RECONNECTING {
                    self.reconnects += 1;
                }
                if !s.remote_ip.is_empty() {
                    self.remote = Some((s.remote_ip.clone(), s.remote_port));
                }
                // An exit after a refused sign-in or a fatal error is that
                // failure.
                let keep_refusal = s.name == "EXITING"
                    && matches!(
                        self.status.minor,
                        minor::CONN_AUTH_FAILED | minor::CONN_FAILED
                    );
                if !keep_refusal {
                    self.status = s.status();
                }
                if s.name != "AUTH_PENDING" {
                    self.url = None;
                }
                if let Some(u) = &self.url {
                    self.status.message = u.clone();
                }
            }
            Line::Bytes(i, o) => {
                self.bytes_in = *i;
                self.bytes_out = *o;
            }
            Line::WebAuth(u) => {
                self.url = Some(u.clone());
                self.status = Status {
                    major: major::SESSION,
                    minor: minor::SESS_AUTH_URL,
                    message: u.clone(),
                };
            }
            Line::AuthFailed(why) => {
                self.auth_failed += 1;
                self.url = None;
                self.status = Status {
                    major: major::CONNECTION,
                    minor: minor::CONN_AUTH_FAILED,
                    message: why.clone(),
                };
            }
            Line::NeedsCredentials => {
                self.status = Status {
                    major: major::SESSION,
                    minor: minor::SESS_AUTH_USERPASS,
                    message: String::new(),
                };
            }
            Line::Fatal(why) => {
                self.status = Status {
                    major: major::CONNECTION,
                    minor: minor::CONN_FAILED,
                    message: why.clone(),
                };
            }
            _ => {}
        }
        *self != before
    }

    /// As a [`Session`] at `path`, started from `ovpn` at `created`.
    pub fn session(&self, path: &str, ovpn: &str, server: &str, created: f64) -> Session {
        let mut stats = BTreeMap::new();
        stats.insert("BYTES_IN".to_string(), self.bytes_in);
        stats.insert("BYTES_OUT".to_string(), self.bytes_out);
        stats.insert("AUTH_FAILED".to_string(), self.auth_failed);
        stats.insert("N_RECONNECT".to_string(), self.reconnects);
        Session {
            path: path.to_string(),
            config_name: ovpn.to_string(),
            server: server.to_string(),
            device: String::new(),
            created,
            status: self.status.clone(),
            transport: self
                .remote
                .as_ref()
                .map(|(h, p)| ("udp".to_string(), h.clone(), *p)),
            stats,
            backend_pid: 0,
            owner: None,
            profile: None,
            foreign: false,
            remotes: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openvpn::Kind;

    /// A connect with a web sign-in, as openvpn 2.6 tells it (addresses and
    /// the sign-in page replaced).
    const SIGN_IN: &str = "\
ENTER PASSWORD:
SUCCESS: password is correct
>INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info
>HOLD:Waiting for hold release:0
SUCCESS: real-time state notification set to ON
SUCCESS: bytecount interval changed
SUCCESS: hold release succeeded
>STATE:1766600000,RESOLVE,,,,,,
>STATE:1766600000,WAIT,,,,,,
>STATE:1766600001,AUTH,,,,,,
>STATE:1766600001,AUTH_PENDING,timeout 300,,,,,
>INFOMSG:WEB_AUTH::https://vpn.example.com/auth/abc123
>STATE:1766600030,GET_CONFIG,,,,,,
>STATE:1766600030,ASSIGN_IP,,10.8.0.6,,,,
>STATE:1766600031,ADD_ROUTES,,,,,,
>STATE:1766600031,CONNECTED,SUCCESS,10.8.0.6,203.0.113.10,1194,,,
>BYTECOUNT:5120,2048
";

    fn run(text: &str) -> (Live, Vec<Status>) {
        let mut live = Live::new();
        let mut seen = vec![];
        for l in text.lines() {
            if live.take(&parse(l)) {
                seen.push(live.status.clone());
            }
        }
        (live, seen)
    }

    #[test]
    fn a_web_sign_in_then_connected() {
        let (live, seen) = run(SIGN_IN);
        assert!(seen.iter().any(|s| s.kind() == Kind::SignIn
            && s.url().as_deref() == Some("https://vpn.example.com/auth/abc123")));
        assert_eq!(live.status.kind(), Kind::Connected);
        assert_eq!(live.url, None, "the page is done with");
        assert_eq!((live.bytes_in, live.bytes_out), (5120, 2048));
        assert_eq!(live.remote, Some(("203.0.113.10".into(), 1194)));
        let s = live.session("mgmt:7505", "/p/work.ovpn", "vpn.example.com", 1.0);
        assert_eq!(s.stat("BYTES_IN"), 5120);
        assert_eq!(s.status.describe(), "connected");
    }

    #[test]
    fn the_page_survives_the_state_lines_while_waiting() {
        let (live, _) = run(
            ">STATE:1,AUTH_PENDING,timeout 300,,,,,\n>INFOMSG:WEB_AUTH::https://x.example/a\n>STATE:2,AUTH_PENDING,timeout 300,,,,,\n",
        );
        assert_eq!(live.status.url().as_deref(), Some("https://x.example/a"));
    }

    #[test]
    fn a_refused_sign_in_stays_refused_as_it_exits() {
        let (live, _) =
            run(">PASSWORD:Verification Failed: 'Auth'\n>STATE:9,EXITING,auth-failure,,,,,\n");
        assert_eq!(live.status.kind(), Kind::Failed);
        assert_eq!(live.status.minor, minor::CONN_AUTH_FAILED);
        assert_eq!(live.auth_failed, 1);
    }

    #[test]
    fn reconnects_and_ends() {
        let (live, _) = run(
            ">STATE:1,CONNECTED,SUCCESS,10.8.0.6,203.0.113.10,1194,,,\n>STATE:2,RECONNECTING,ping-restart,,,,,\n>STATE:3,RECONNECTING,ping-restart,,,,,\n>STATE:4,CONNECTED,SUCCESS,10.8.0.6,203.0.113.10,1194,,,\n>STATE:5,EXITING,SIGTERM,,,,,\n",
        );
        assert_eq!(live.reconnects, 1, "one reconnect, told twice");
        assert_eq!(live.status.kind(), Kind::Ended);
    }

    #[test]
    fn a_fatal_error_fails_with_its_words() {
        let (live, _) =
            run(">FATAL:Cannot open TUN/TAP dev\n>STATE:3,EXITING,exit-with-notification,,,,,\n");
        assert_eq!(live.status.kind(), Kind::Failed);
        assert!(live.status.describe().contains("TUN/TAP"));
    }

    #[test]
    fn lines_read_as_the_manual_writes_them() {
        assert_eq!(parse("ENTER PASSWORD:"), Line::Password);
        assert_eq!(parse(">BYTECOUNT:10,20\r"), Line::Bytes(10, 20));
        assert_eq!(parse(">HOLD:Waiting for hold release:0"), Line::Hold);
        assert_eq!(
            parse(">PASSWORD:Need 'Auth' username/password"),
            Line::NeedsCredentials
        );
        assert_eq!(
            parse(">INFOMSG:OPEN_URL:https://a.example/x"),
            Line::WebAuth("https://a.example/x".into())
        );
        assert_eq!(
            parse("ERROR: unknown command"),
            Line::Error("unknown command".into())
        );
        assert!(
            matches!(parse("1766600031,CONNECTED,SUCCESS,10.8.0.6,1.2.3.4,1194,,,"), Line::State(s) if s.name == "CONNECTED")
        );
        assert_eq!(parse("END"), Line::Other);
        assert_eq!(parse(">LOG:1766600000,I,something"), Line::Other);
    }
}
