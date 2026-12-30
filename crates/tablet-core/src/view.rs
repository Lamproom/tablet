//! What the drawer shows and offers, decided here without any drawing, so
//! the rules have tests: which profile the lamp is about and the one action
//! that fits it.

use crate::checks::{Probe, parse_target};
use crate::config::LanPeer;
use crate::model::{Phase, ProfileView, Snapshot};
use crate::network::{LanCheck, LinkView, PortalState, WifiState};
use crate::protocol::Request;
use crate::text::span;

/// Semantic tone for cards and status indicators, independent of toolkit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardTone {
    Go,
    Caution,
    Burn,
    Stop,
    Frost,
    Idle,
}

/// Computes the honest visual tone for an Ethernet link card.
/// A link with carrier still reads `Caution` when LAN probes/DNS fail or speed
/// is degraded, `Burn` under a captive portal, and `Stop`/`Idle` without carrier.
pub fn ethernet_tone(link: &LinkView, lan: Option<&LanCheck>, online: bool) -> CardTone {
    if !link.carrier {
        return if online {
            CardTone::Idle
        } else {
            CardTone::Stop
        };
    }
    if link.default_route
        && let Some(l) = lan
    {
        if l.portal.is_captive() {
            return CardTone::Burn;
        }
        if l.failed() > 0 || l.dns_ok == Some(false) || matches!(l.portal, PortalState::Suspected) {
            return CardTone::Caution;
        }
    }
    if link.degraded_speed {
        return CardTone::Caution;
    }
    CardTone::Go
}

/// Computes the honest visual tone for a Wi-Fi summary or active card.
/// Under a captive portal on the active link, Wi-Fi never reads green.
pub fn wifi_tone(wifi: &WifiState, lan: Option<&LanCheck>, on_default: bool) -> CardTone {
    if wifi.active_ssid.is_some() {
        if on_default && let Some(l) = lan {
            if l.portal.is_captive() {
                return CardTone::Burn;
            }
            if l.failed() > 0
                || l.dns_ok == Some(false)
                || matches!(l.portal, PortalState::Suspected)
            {
                return CardTone::Caution;
            }
        }
        return CardTone::Go;
    }
    if wifi.rfkill_blocked {
        CardTone::Caution
    } else {
        CardTone::Idle
    }
}

/// Short uppercase status badge text for a Wi-Fi card.
pub fn wifi_status_label(
    wifi: &WifiState,
    lan: Option<&LanCheck>,
    on_default: bool,
) -> &'static str {
    if wifi.active_ssid.is_some() {
        if on_default && let Some(l) = lan {
            if l.portal.is_captive() {
                return "SIGN IN REQUIRED";
            }
            if l.failed() > 0
                || l.dns_ok == Some(false)
                || matches!(l.portal, PortalState::Suspected)
            {
                return "DEGRADED";
            }
        }
        return "CONNECTED";
    }
    if wifi.rfkill_blocked {
        "RFKILL BLOCKED"
    } else if wifi.powered {
        "RADIO ON"
    } else {
        "STANDBY"
    }
}

/// Extracts the bare host portion of a probe target (`host:port`, `[v6]:port`, or bare host).
pub fn probe_host(target: &str) -> String {
    match parse_target(target) {
        Ok((host, _)) => host,
        Err(_) => target.to_string(),
    }
}

/// Matches a probe target against configured `[[network.peer]]` entries by host or name.
pub fn peer_for_probe<'a>(target: &str, peers: &'a [LanPeer]) -> Option<&'a LanPeer> {
    let host = probe_host(target);
    peers
        .iter()
        .find(|p| p.host.eq_ignore_ascii_case(&host) || p.name.eq_ignore_ascii_case(&host))
}

/// Friendly display name for a LAN probe (configured peer name when matched, else host).
pub fn probe_display_name(target: &str, peers: &[LanPeer]) -> String {
    if let Some(peer) = peer_for_probe(target, peers) {
        return peer.name.clone();
    }
    probe_host(target)
}

/// Whether a LAN probe target matches an optional peer in config.
pub fn is_optional_probe(target: &str, peers: &[LanPeer]) -> bool {
    peer_for_probe(target, peers).is_some_and(|p| p.optional)
}

/// Finds the live LAN probe matching a configured peer by either its host or name.
pub fn probe_for_peer<'a>(peer: &LanPeer, lan: Option<&'a LanCheck>) -> Option<&'a Probe> {
    let lan = lan?;
    lan.probes.iter().find(|pr| {
        let host = probe_host(&pr.target);
        host.eq_ignore_ascii_case(&peer.host) || host.eq_ignore_ascii_case(&peer.name)
    })
}

/// Total failing/degraded items across LAN, portal, and active VPN checks.
/// Shown as a failure count badge on the Checks tab only when non-zero.
pub fn checks_failed_count(s: &Snapshot) -> u32 {
    let mut n = 0u32;
    if let Some(lan) = &s.network.lan {
        n += lan.failed() as u32;
        if lan.dns_ok == Some(false) {
            n += 1;
        }
        if !matches!(lan.portal, PortalState::Clear) {
            n += 1;
        }
    }
    for p in s.profiles.iter().filter(|p| p.phase != Phase::Off) {
        if let Some(ch) = &p.checks {
            n += ch
                .probes
                .iter()
                .filter(|pr| !pr.ok || pr.bypasses(&ch.device))
                .count() as u32;
            n += ch.dns_missing.len() as u32;
            if ch.dns_error.is_some() {
                n += 1;
            }
            if ch.no_device.is_some() {
                n += 1;
            }
        }
    }
    n
}

/// How badly a profile wants attention; the lamp shows the most urgent.
fn urgency(p: &ProfileView) -> u8 {
    match p.phase {
        Phase::SignIn => 6,
        Phase::Failed => 5,
        Phase::Dropped => 4,
        Phase::Stale => 3,
        Phase::Starting | Phase::Reconnecting => 2,
        // The lamp is amber about it, so it is about this one.
        Phase::Held if p.health.degraded() => 1,
        Phase::Held | Phase::Off => 0,
    }
}

/// The profile the lamp is about: the one in the most trouble, else one
/// that is held, else the default one.
pub fn subject(s: &Snapshot) -> Option<&ProfileView> {
    let worst = s.profiles.iter().map(urgency).max().unwrap_or(0);
    if worst > 0 {
        return s.profiles.iter().find(|p| urgency(p) == worst);
    }
    s.profiles
        .iter()
        .find(|p| p.default && p.phase == Phase::Held)
        .or_else(|| s.profiles.iter().find(|p| p.phase == Phase::Held))
        .or_else(|| s.default_profile())
}

/// A button, and what Enter does when it is the panel's primary one.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    /// As the button says it.
    pub label: String,
    /// In a word or two, for the footer.
    pub short: &'static str,
    pub request: Request,
}

/// What a button does.
#[derive(Debug, Clone, PartialEq)]
pub enum Act {
    Send(Request),
    /// Checks the profile and says so while it does.
    Check(String),
    /// Puts this on the clipboard.
    Copy(String),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Button {
    pub label: String,
    pub act: Act,
    /// The panel's primary action. At most one button has it.
    pub primary: bool,
    /// Off while what it would do is under way.
    pub enabled: bool,
    /// Takes a second press: it would end a tunnel that works.
    pub confirm: bool,
}

/// What finishes a sign-in that has no web page: a username and password, a
/// one-time code, a smart card. openvpn3 asks for those in a terminal.
pub const SIGN_IN_BY_HAND: &str = "openvpn3 session-auth";

/// A profile's buttons: its primary action first, what ends something last.
/// `terminal`: there is one to open for a sign-in by hand. A tunnel that is
/// up has the same buttons in the same places whether it is stale or not: it
/// may recover between two clicks.
pub fn buttons(p: &ProfileView, primary: Option<&Action>, terminal: bool) -> Vec<Button> {
    let profile = Some(p.name.clone());
    let busy = p.busy.as_deref();
    let ending = busy == Some("disconnecting");
    let mut out = vec![];
    let mut add = |label: &str, act: Act, enabled: bool| {
        let primary = matches!(
            (&act, primary),
            (Act::Send(r), Some(a)) if *r == a.request
        );
        out.push(Button {
            label: label.into(),
            act,
            primary,
            enabled,
            confirm: false,
        });
    };
    if let Some(a) = profile_action(p) {
        add(&a.label, Act::Send(a.request), !ending);
    }
    if p.phase == Phase::SignIn && !p.signin_page {
        if terminal {
            add(
                "Answer in a terminal",
                Act::Send(Request::SignInByHand),
                !ending,
            );
        }
        add("Copy command", Act::Copy(SIGN_IN_BY_HAND.into()), true);
    }
    if p.phase == Phase::Held {
        add(
            "Reconnect",
            Act::Send(Request::Reconnect {
                profile: profile.clone(),
            }),
            !ending,
        );
    }
    if matches!(p.phase, Phase::Held | Phase::Stale) {
        let checking = busy == Some("checking");
        add(
            if checking {
                "Checking\u{2026}"
            } else {
                "Check now"
            },
            Act::Check(p.name.clone()),
            !checking,
        );
    }
    let disconnect = Act::Send(Request::Disconnect {
        profile: profile.clone(),
        session: None,
    });
    match p.phase {
        Phase::Held | Phase::Stale => add(
            if ending {
                "Disconnecting\u{2026}"
            } else {
                "Disconnect"
            },
            disconnect,
            !ending,
        ),
        Phase::SignIn | Phase::Starting | Phase::Reconnecting => add(
            if ending {
                "Cancelling\u{2026}"
            } else {
                "Cancel"
            },
            disconnect,
            !ending,
        ),
        Phase::Failed | Phase::Dropped => {
            add("Dismiss", Act::Send(Request::Ack { profile }), true);
        }
        Phase::Off => {}
    }
    for b in &mut out {
        b.confirm = p.phase == Phase::Held && matches!(b.act, Act::Send(Request::Reconnect { .. }));
    }
    out
}

/// The big line of a profile's card: what it is, and for how long. Nothing
/// for one that is off.
pub fn headline(p: &ProfileView, now: f64) -> Option<String> {
    let for_ = |at: f64| span(now - at);
    Some(match p.phase {
        Phase::Off => return None,
        Phase::Held => format!("held {}", for_(p.connected_at.unwrap_or(p.since))),
        Phase::SignIn if p.signin_page => "sign in to go on".into(),
        Phase::SignIn => "openvpn3 is asking".into(),
        Phase::Failed | Phase::Dropped => {
            format!("{} {} ago", p.phase.label(), for_(p.since))
        }
        Phase::Starting | Phase::Reconnecting | Phase::Stale => {
            format!("{} {}", p.phase.label(), for_(p.since))
        }
    })
}

/// Profiles in the order the drawer shows them: trouble first, then what is
/// up, then the rest, each as the config has them.
pub fn ordered(s: &Snapshot) -> Vec<&ProfileView> {
    let mut v: Vec<&ProfileView> = s.profiles.iter().collect();
    v.sort_by_key(|p| std::cmp::Reverse((urgency(p), p.phase == Phase::Held)));
    v
}

/// Under the drawer's name: which profile or primary link the lamp is about.
pub fn subtitle(s: &Snapshot) -> String {
    let link_note = s.network.default_link().map(|l| {
        if let Some(ssid) = s
            .network
            .wifi
            .active_ssid
            .as_deref()
            .filter(|_| l.kind == crate::network::LinkKind::Wifi)
        {
            format!("{} ({ssid})", l.name)
        } else if let Some(spd) = l.speed_label() {
            format!("{} {spd}", l.name)
        } else {
            l.name.clone()
        }
    });
    match subject(s) {
        Some(p) if s.profiles.len() > 1 => {
            let up = s.profiles.iter().filter(|p| p.phase == Phase::Held).count();
            format!("{} \u{b7} {up} of {} held", p.name, s.profiles.len())
        }
        Some(p) if p.phase == Phase::Off => {
            if let Some(ln) = link_note {
                ln
            } else {
                p.name.clone()
            }
        }
        Some(p) => {
            if let Some(ln) = link_note {
                format!("{} \u{b7} {ln}", p.name)
            } else {
                p.name.clone()
            }
        }
        None if s.others.len() == 1 => "1 session without a profile".into(),
        None if !s.others.is_empty() => format!("{} sessions without a profile", s.others.len()),
        None => link_note.unwrap_or_else(|| "no profiles yet".into()),
    }
}

/// The chip in the drawer's corner.
pub fn chip(s: &Snapshot) -> String {
    match s.lamp.as_str() {
        "connecting" => "connecting".into(),
        "broken" => "openvpn3 broken".into(),
        "portal" => "captive portal".into(),
        "down" => "link down".into(),
        "lan-ok" => "lan ok".into(),
        "wifi-ok" => "wifi ok".into(),
        "degraded" => match s.word.as_str() {
            "dns" => "dns missing".into(),
            "probes" => "probes failing".into(),
            "route" => "not through it".into(),
            "config" => "config broken".into(),
            "lan" => "lan failing".into(),
            "link" => "link slow".into(),
            w => w.to_string(),
        },
        "unchecked" => "not proven".into(),
        "signin" => "sign in".into(),
        "asking" => "asked".into(),
        l => l.to_string(),
    }
}

/// What the keys do right now, as (key, what it does) for the footer.
pub fn hints(s: &Snapshot) -> Vec<(&'static str, &'static str)> {
    hints_for_tab(s, "now")
}

/// Tab-aware footer key hints. Keeps shortcuts accurate per tab without adding
/// conflicting single-letter bindings.
pub fn hints_for_tab(s: &Snapshot, tab: &str) -> Vec<(&'static str, &'static str)> {
    let mut keys = vec![];
    if let Some(a) = primary(s) {
        keys.push(("Enter", a.short));
    }
    if s.asks.iter().any(|a| !a.accepted) {
        keys.push(("n", "not now"));
    }
    let enter_does = primary(s).is_some_and(|a| a.short == "reconnect");
    if reconnect_key(s).is_some() && !enter_does {
        keys.push(("r", "reconnect"));
    }
    if tab == "wifi" {
        keys.push(("arrows", "move"));
        keys.push(("/", "filter"));
    }
    if matches!(tab, "now" | "checks" | "map")
        && (s.profiles.iter().any(|p| p.phase.up()) || s.network.online)
    {
        keys.push(("k", "check"));
    }
    if tab != "wifi" && s.network.wifi.device.is_some() {
        keys.push(("w", "wi-fi"));
    }
    keys.push(("1-6", "tabs"));
    keys.push(("Esc", "close"));
    keys
}

/// What `r` reconnects, and whether to ask first: it would end a tunnel
/// that works, or something on its way.
pub fn reconnect_key(s: &Snapshot) -> Option<(String, bool)> {
    let p = subject(s)?;
    match p.phase {
        Phase::Off => None,
        Phase::Stale | Phase::Failed | Phase::Dropped => Some((p.name.clone(), false)),
        Phase::Held | Phase::SignIn | Phase::Starting | Phase::Reconnecting => {
            Some((p.name.clone(), true))
        }
    }
}

/// The one thing to do about a profile, if there is one. Never something
/// that ends a tunnel that works or cancels what you started.
pub fn profile_action(p: &ProfileView) -> Option<Action> {
    let profile = Some(p.name.clone());
    match p.phase {
        Phase::Off => Some(Action {
            label: "Connect".into(),
            short: "connect",
            request: Request::Connect { profile },
        }),
        Phase::Stale | Phase::Failed | Phase::Dropped => Some(Action {
            label: "Reconnect".into(),
            short: "reconnect",
            request: Request::Reconnect { profile },
        }),
        Phase::SignIn if p.signin_page => Some(Action {
            label: "Open sign-in".into(),
            short: "open sign-in",
            request: Request::OpenSignIn { profile },
        }),
        Phase::SignIn | Phase::Held | Phase::Starting | Phase::Reconnecting => None,
    }
}

/// The panel's one primary action, which is what Enter does: accept a
/// waiting request, else what fits the profile the lamp is about.
pub fn primary(s: &Snapshot) -> Option<Action> {
    if let Some(a) = s.asks.iter().find(|a| !a.accepted) {
        return Some(Action {
            label: format!("Connect {}", a.profile),
            short: "accept",
            request: Request::Answer {
                id: a.id,
                connect: true,
            },
        });
    }
    if s.network.is_captive() && s.network.portal_page {
        return Some(Action {
            label: "Open portal sign-in".into(),
            short: "portal",
            request: Request::OpenPortal,
        });
    }
    profile_action(subject(s)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Ask;

    fn profile(name: &str, phase: Phase) -> ProfileView {
        ProfileView {
            name: name.into(),
            phase,
            ..Default::default()
        }
    }

    fn snap(profiles: Vec<ProfileView>) -> Snapshot {
        Snapshot {
            profiles,
            ..Default::default()
        }
    }

    #[test]
    fn the_action_is_about_the_profile_in_trouble() {
        let mut work = profile("work", Phase::Held);
        work.default = true;
        let s = snap(vec![work, profile("lab", Phase::Dropped)]);
        assert_eq!(subject(&s).unwrap().name, "lab");
        assert_eq!(
            primary(&s).unwrap().request,
            Request::Reconnect {
                profile: Some("lab".into())
            }
        );
    }

    #[test]
    fn no_action_ever_ends_a_tunnel_that_works() {
        for phase in [
            Phase::Held,
            Phase::Starting,
            Phase::Reconnecting,
            Phase::SignIn,
        ] {
            assert_eq!(profile_action(&profile("work", phase)), None, "{phase:?}");
        }
        for phase in [
            Phase::Off,
            Phase::Starting,
            Phase::SignIn,
            Phase::Held,
            Phase::Reconnecting,
            Phase::Stale,
            Phase::Failed,
            Phase::Dropped,
        ] {
            if let Some(a) = primary(&snap(vec![profile("work", phase)])) {
                assert!(!matches!(a.request, Request::Disconnect { .. }));
            }
        }
    }

    #[test]
    fn a_waiting_request_comes_first_and_an_accepted_one_does_not() {
        let mut s = snap(vec![profile("work", Phase::Off)]);
        s.asks.push(Ask {
            id: 3,
            profile: "work".into(),
            ..Default::default()
        });
        assert_eq!(
            primary(&s).unwrap().request,
            Request::Answer {
                id: 3,
                connect: true
            }
        );
        s.asks[0].accepted = true;
        s.profiles[0].phase = Phase::SignIn;
        s.profiles[0].signin_page = true;
        assert_eq!(primary(&s).unwrap().short, "open sign-in");
    }

    #[test]
    fn one_primary_button_in_the_whole_panel() {
        let mut s = snap(vec![
            profile("work", Phase::Off),
            profile("lab", Phase::Dropped),
            profile("eu", Phase::Off),
        ]);
        let count = |s: &Snapshot| {
            let a = primary(s);
            s.profiles
                .iter()
                .flat_map(|p| buttons(p, a.as_ref(), false))
                .filter(|b| b.primary)
                .count()
        };
        assert_eq!(count(&s), 1);
        // A waiting request has it instead.
        s.asks.push(Ask {
            id: 1,
            profile: "work".into(),
            ..Default::default()
        });
        assert_eq!(count(&s), 0);
    }

    #[test]
    fn what_ends_something_is_last_and_off_while_it_happens() {
        for phase in [
            Phase::Held,
            Phase::Stale,
            Phase::Starting,
            Phase::SignIn,
            Phase::Reconnecting,
        ] {
            let mut p = profile("work", phase);
            let ends = |p: &ProfileView| {
                let b = buttons(p, None, true);
                let last = b.last().unwrap().clone();
                assert!(matches!(last.act, Act::Send(Request::Disconnect { .. })));
                last.enabled
            };
            assert!(ends(&p));
            p.busy = Some("disconnecting".into());
            assert!(!ends(&p));
        }
    }

    #[test]
    fn a_tunnel_that_recovers_keeps_its_buttons_where_they_were() {
        let acts = |phase| -> Vec<(Act, bool)> {
            buttons(&profile("work", phase), None, true)
                .into_iter()
                .map(|b| (b.act, b.confirm))
                .collect()
        };
        let (held, stale) = (acts(Phase::Held), acts(Phase::Stale));
        let what = |v: &[(Act, bool)]| v.iter().map(|x| x.0.clone()).collect::<Vec<_>>();
        assert_eq!(what(&held), what(&stale));
        // And ending one that works takes two presses.
        assert!(held[0].1, "{held:?}");
        assert!(!stale.iter().any(|x| x.1));
    }

    #[test]
    fn the_chip_and_the_subject_are_about_the_same_profile() {
        let mut work = profile("work", Phase::Held);
        work.default = true;
        work.health = crate::checks::Health::Good;
        let mut lab = profile("lab", Phase::Held);
        lab.health = crate::checks::Health::Failing;
        let mut s = snap(vec![profile("eu", Phase::Off), work, lab]);
        assert_eq!(crate::bar::lamp(&s), ("degraded", "probes"));
        assert_eq!(subject(&s).unwrap().name, "lab");
        // With nothing wrong, the default one of those that are held.
        s.profiles[2].health = crate::checks::Health::Good;
        s.profiles.swap(1, 2);
        assert_eq!(subject(&s).unwrap().name, "work");
        s.profiles[2].default = false;
        assert_eq!(subject(&s).unwrap().name, "lab", "else the first");
    }

    #[test]
    fn a_sign_in_without_a_page_says_how() {
        let p = profile("work", Phase::SignIn);
        let b = buttons(&p, None, false);
        assert!(b.iter().any(|b| b.act == Act::Copy(SIGN_IN_BY_HAND.into())));
        assert!(!b.iter().any(|b| b.act == Act::Send(Request::SignInByHand)));
        assert!(
            buttons(&p, None, true)
                .iter()
                .any(|b| b.act == Act::Send(Request::SignInByHand))
        );
    }

    #[test]
    fn headlines_say_what_and_for_how_long() {
        let mut p = profile("work", Phase::Stale);
        p.connected_at = Some(0.0);
        p.since = 7200.0;
        assert_eq!(headline(&p, 7380.0).as_deref(), Some("stale 3m"));
        p.phase = Phase::Held;
        assert_eq!(headline(&p, 7380.0).as_deref(), Some("held 2h 3m"));
        p.phase = Phase::Dropped;
        assert_eq!(headline(&p, 7380.0).as_deref(), Some("dropped 3m ago"));
        p.phase = Phase::Off;
        assert_eq!(headline(&p, 7380.0), None);
    }

    /// The footer's line, as bar-anchor's footer shows it.
    fn footer(s: &Snapshot) -> String {
        hints(s)
            .iter()
            .map(|(k, w)| format!("{k} {w}"))
            .collect::<Vec<_>>()
            .join(" \u{b7} ")
    }

    #[test]
    fn the_footer_says_what_the_keys_do_now() {
        let mut s = snap(vec![profile("work", Phase::Held)]);
        assert!(!footer(&s).contains("Enter"));
        assert!(footer(&s).contains("k check"));
        assert_eq!(reconnect_key(&s), Some(("work".into(), true)));
        s.profiles[0].phase = Phase::Failed;
        assert!(footer(&s).starts_with("Enter reconnect"));
        assert_eq!(reconnect_key(&s), Some(("work".into(), false)));
        s.asks.push(Ask::default());
        assert!(footer(&s).starts_with("Enter accept \u{b7} n not now"));
        s.profiles[0].phase = Phase::Off;
        assert_eq!(reconnect_key(&s), None);
    }

    #[test]
    fn trouble_comes_first() {
        let s = snap(vec![
            profile("a", Phase::Off),
            profile("b", Phase::Held),
            profile("c", Phase::Dropped),
            profile("d", Phase::Off),
        ]);
        let names: Vec<&str> = ordered(&s).iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["c", "b", "a", "d"]);
        assert_eq!(subtitle(&s), "c \u{b7} 1 of 4 held");
    }

    #[test]
    fn nothing_to_act_on() {
        assert_eq!(primary(&snap(vec![])), None);
        let mut lab = profile("lab", Phase::Off);
        lab.default = true;
        let s = snap(vec![profile("work", Phase::Off), lab]);
        assert_eq!(subject(&s).unwrap().name, "lab");
    }

    #[test]
    fn ethernet_and_wifi_tones_reflect_real_health() {
        let mut eth = LinkView {
            name: "eth0".into(),
            carrier: true,
            default_route: true,
            ..Default::default()
        };
        let mut lan = LanCheck {
            probes: vec![Probe {
                target: "192.0.2.1:53".into(),
                ok: true,
                ms: 1,
                ..Default::default()
            }],
            portal: PortalState::Clear,
            dns_ok: Some(true),
            ..Default::default()
        };
        assert_eq!(ethernet_tone(&eth, Some(&lan), true), CardTone::Go);

        // Failing probe degrades the link tone even when carrier is up.
        lan.probes[0].ok = false;
        assert_eq!(ethernet_tone(&eth, Some(&lan), true), CardTone::Caution);

        // Captive portal overrides connected Wi-Fi and Ethernet to burn.
        lan.portal = PortalState::Captive {
            portal_host: "login.example".into(),
        };
        assert_eq!(ethernet_tone(&eth, Some(&lan), true), CardTone::Burn);
        let wifi = WifiState {
            powered: true,
            active_ssid: Some("Cafe-Guest".into()),
            ..Default::default()
        };
        assert_eq!(wifi_tone(&wifi, Some(&lan), true), CardTone::Burn);
        assert_eq!(
            wifi_status_label(&wifi, Some(&lan), true),
            "SIGN IN REQUIRED"
        );
        // On a non-default Wi-Fi link, LAN portal does not taint it; when default is clear, Go.
        assert_eq!(wifi_tone(&wifi, Some(&lan), false), CardTone::Go);
        lan.portal = PortalState::Clear;
        lan.probes[0].ok = true;
        assert_eq!(wifi_tone(&wifi, Some(&lan), true), CardTone::Go);
        assert_eq!(wifi_status_label(&wifi, Some(&lan), true), "CONNECTED");

        // No carrier reads Stop when whole host is offline, Idle when another link is online.
        eth.carrier = false;
        assert_eq!(ethernet_tone(&eth, Some(&lan), false), CardTone::Stop);
        assert_eq!(ethernet_tone(&eth, Some(&lan), true), CardTone::Idle);
    }

    #[test]
    fn peer_matching_handles_ipv4_ipv6_and_names() {
        let peers = vec![
            LanPeer {
                name: "nas".into(),
                host: "192.0.2.51".into(),
                note: "storage".into(),
                optional: false,
            },
            LanPeer {
                name: "v6box".into(),
                host: "fd00::1".into(),
                note: "ipv6".into(),
                optional: false,
            },
        ];
        assert_eq!(probe_display_name("192.0.2.51:443", &peers), "nas");
        assert_eq!(probe_display_name("nas:443", &peers), "nas");
        assert_eq!(probe_display_name("[fd00::1]:22", &peers), "v6box");
        assert_eq!(probe_display_name("[fd00::2]:22", &peers), "fd00::2");

        let lan = LanCheck {
            probes: vec![
                Probe {
                    target: "192.0.2.51:443".into(),
                    ok: true,
                    ms: 1,
                    ..Default::default()
                },
                Probe {
                    target: "[fd00::1]:22".into(),
                    ok: false,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert_eq!(probe_for_peer(&peers[0], Some(&lan)).unwrap().ms, 1);
        assert!(!probe_for_peer(&peers[1], Some(&lan)).unwrap().ok);
    }

    #[test]
    fn checks_failed_count_tallies_lan_portal_and_vpn_issues() {
        let mut s = snap(vec![profile("work", Phase::Held)]);
        s.network.lan = Some(LanCheck {
            probes: vec![Probe {
                target: "192.0.2.1:53".into(),
                ok: false,
                ..Default::default()
            }],
            portal: PortalState::Captive {
                portal_host: "login.example".into(),
            },
            dns_ok: Some(false),
            ..Default::default()
        });
        s.profiles[0].checks = Some(crate::checks::Report {
            device: "tun0".into(),
            probes: vec![Probe {
                target: "api.example:443".into(),
                ok: true,
                via: Some("eth0".into()),
                ..Default::default()
            }],
            dns_missing: vec!["zone corp.example".into()],
            ..Default::default()
        });
        // 1 failed LAN probe + 1 captive portal + 1 DNS fail + 1 bypassed VPN probe + 1 missing DNS
        assert_eq!(checks_failed_count(&s), 5);
        // Setting both dns_error and no_device increments by 2 (one per card row).
        let ch = s.profiles[0].checks.as_mut().unwrap();
        ch.dns_error = Some("polkit denied".into());
        ch.no_device = Some("tun0".into());
        assert_eq!(checks_failed_count(&s), 7);
    }

    #[test]
    fn hints_for_tab_match_active_shortcuts() {
        let mut s = snap(vec![profile("work", Phase::Failed)]);
        s.network.online = true;
        s.network.wifi.device = Some("wlan0".into());

        let wifi = hints_for_tab(&s, "wifi");
        assert!(wifi.contains(&("Enter", "reconnect")));
        assert!(wifi.contains(&("arrows", "move")));
        assert!(!wifi.iter().any(|(k, _)| *k == "Tab"));
        assert!(!wifi.iter().any(|(k, _)| *k == "w"));

        let map = hints_for_tab(&s, "map");
        assert!(map.contains(&("Enter", "reconnect")));
        assert!(map.contains(&("w", "wi-fi")));
        assert!(map.contains(&("k", "check")));

        // When held, Enter is absent and `r` reconnect is shown on every tab.
        s.profiles[0].phase = Phase::Held;
        let checks = hints_for_tab(&s, "checks");
        assert!(!checks.iter().any(|(k, _)| *k == "Enter"));
        assert!(checks.contains(&("r", "reconnect")));
        assert!(checks.contains(&("w", "wi-fi")));
    }

    #[test]
    fn optional_peers_are_matched_and_do_not_warn_when_offline() {
        let peers = vec![
            LanPeer {
                name: "nas".into(),
                host: "192.0.2.51".into(),
                note: "storage".into(),
                optional: false,
            },
            LanPeer {
                name: "handheld".into(),
                host: "192.0.2.60".into(),
                note: "sleeps".into(),
                optional: true,
            },
            LanPeer {
                name: "v6laptop".into(),
                host: "fd00::60".into(),
                note: "portable".into(),
                optional: true,
            },
        ];
        assert!(!is_optional_probe("192.0.2.51:22", &peers));
        assert!(is_optional_probe("192.0.2.60:22", &peers));
        assert!(is_optional_probe("handheld:22", &peers));
        assert!(is_optional_probe("[fd00::60]:22", &peers));
        assert!(!is_optional_probe("192.0.2.99:22", &peers));

        let eth = LinkView {
            name: "eth0".into(),
            carrier: true,
            default_route: true,
            ..Default::default()
        };
        let wifi = WifiState {
            powered: true,
            active_ssid: Some("Home".into()),
            ..Default::default()
        };
        let mut lan = LanCheck {
            probes: vec![
                Probe {
                    target: "192.0.2.51:22".into(),
                    ok: true,
                    ms: 1,
                    ..Default::default()
                },
                Probe {
                    target: "192.0.2.60:22".into(),
                    ok: false,
                    optional: true,
                    ..Default::default()
                },
            ],
            portal: PortalState::Clear,
            dns_ok: Some(true),
            ..Default::default()
        };
        assert_eq!(ethernet_tone(&eth, Some(&lan), true), CardTone::Go);
        assert_eq!(wifi_tone(&wifi, Some(&lan), true), CardTone::Go);
        assert_eq!(wifi_status_label(&wifi, Some(&lan), true), "CONNECTED");

        let mut s = snap(vec![profile("work", Phase::Off)]);
        s.network.lan = Some(lan.clone());
        assert_eq!(checks_failed_count(&s), 0);

        // A required failure still triggers Caution, DEGRADED, and increments failure count.
        lan.probes[0].ok = false;
        assert_eq!(ethernet_tone(&eth, Some(&lan), true), CardTone::Caution);
        assert_eq!(wifi_tone(&wifi, Some(&lan), true), CardTone::Caution);
        assert_eq!(wifi_status_label(&wifi, Some(&lan), true), "DEGRADED");
        s.network.lan = Some(lan);
        assert_eq!(checks_failed_count(&s), 1);
    }
}
