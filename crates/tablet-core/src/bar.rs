//! The waybar line: one lamp for every profile, the most urgent state
//! first.

use crate::checks::Health;
use crate::config::Config;
use crate::model::{Phase, Snapshot};
use crate::protocol::BarLine;
use crate::text::{escape, span};

/// The lamp's state and the word beside its glyph, most urgent first: a
/// request waiting on you, a sign-in, something red (`failed`, `dropped`),
/// a captive portal, link down, openvpn3 broken, a stale tunnel, one on its
/// way up, a held one its checks find fault with, a failed LAN probe,
/// openvpn3 not yet answered, a broken config, a held one that works, one
/// nothing proves, a degraded Ethernet speed, online Wi-Fi/LAN, off.
pub fn lamp(s: &Snapshot) -> (&'static str, &'static str) {
    let any = |ph: Phase| s.profiles.iter().any(|p| p.phase == ph);
    let held: Vec<Health> = s
        .profiles
        .iter()
        .filter(|p| p.phase == Phase::Held)
        .map(|p| p.health)
        .collect();
    if s.asks.iter().any(|a| !a.accepted) {
        ("asking", "asked")
    } else if any(Phase::SignIn) {
        ("signin", "sign in")
    } else if any(Phase::Failed) {
        ("failed", "failed")
    } else if any(Phase::Dropped) {
        ("dropped", "dropped")
    } else if s.network.is_captive() {
        ("portal", "portal")
    } else if s.network.seen_online
        && !s.network.online
        && held.iter().all(|h| *h == Health::Offline)
    {
        ("down", "down")
    } else if s.doctor.broken() && held.is_empty() {
        ("broken", "rebuild")
    } else if any(Phase::Stale) {
        ("stale", "stale")
    } else if any(Phase::Starting) || any(Phase::Reconnecting) {
        ("connecting", "\u{2026}")
    } else if let Some(h) = held.iter().find(|h| h.degraded()) {
        ("degraded", h.word())
    } else if s.network.has_lan_failure() {
        ("degraded", "lan")
    } else if s.unknown {
        ("offline", "")
    } else if s.config_error.is_some() {
        ("degraded", "config")
    } else if held.contains(&Health::Good) {
        ("held", "")
    } else if !held.is_empty()
        || s.others
            .iter()
            .any(|o| o.status.kind() == crate::openvpn::Kind::Connected)
    {
        ("unchecked", "")
    } else if s.network.degraded_link().is_some() {
        ("degraded", "link")
    } else if s.network.online {
        match s.network.default_link().map(|l| l.kind) {
            Some(crate::network::LinkKind::Wifi) => ("wifi-ok", ""),
            // Also the bridge or the bond a cable is part of.
            Some(k) if !k.is_tunnel() => ("lan-ok", ""),
            _ => ("off", ""),
        }
    } else {
        ("off", "")
    }
}

/// Optional carrier aspect hint for Gantry's native tablet instrument.
pub fn aspect(s: &Snapshot) -> &'static str {
    let default_kind = s.network.default_link().map(|l| l.kind);
    if s.lamp == "portal" {
        "portal"
    } else if s.lamp == "down" {
        "down"
    } else if up(s) {
        match default_kind {
            Some(crate::network::LinkKind::Wifi) => "vpn-wifi",
            _ => "vpn-eth",
        }
    } else if s.lamp == "wifi-ok" {
        "wifi"
    } else if s.lamp == "lan-ok" {
        "eth"
    } else if s.lamp == "degraded" && s.network.online {
        match default_kind {
            Some(crate::network::LinkKind::Wifi) => "wifi",
            Some(k) if !k.is_tunnel() => "eth",
            _ => "off",
        }
    } else {
        "off"
    }
}

/// A tunnel is up, whatever else is to be said of it.
fn up(s: &Snapshot) -> bool {
    s.profiles
        .iter()
        .any(|p| matches!(p.phase, Phase::Held | Phase::Stale))
        || s.others
            .iter()
            .any(|o| o.status.kind() == crate::openvpn::Kind::Connected)
}

/// The waybar line for a snapshot.
pub fn line(s: &Snapshot, cfg: &Config) -> BarLine {
    let lamp = s.lamp.as_str();
    let icon = match lamp {
        "held" | "unchecked" => &cfg.bar.icon_on,
        "degraded" if up(s) => &cfg.bar.icon_on,
        "broken" => &cfg.bar.icon_broken,
        _ => &cfg.bar.icon_off,
    };
    let w = s.word.as_str();
    let text = if cfg.bar.words && !w.is_empty() {
        if icon.is_empty() {
            w.to_string()
        } else {
            format!("{icon} {w}")
        }
    } else {
        icon.clone()
    };
    let mut class = vec![lamp.to_string()];
    if matches!(lamp, "asking" | "signin" | "connecting") {
        class.push("pulse".into());
    }
    if lamp == "degraded" {
        // Whose fault it is, for what reads the VPN alone off this lamp.
        class.push(
            match s.word.as_str() {
                w @ ("lan" | "link" | "config") => w,
                _ => "tunnel",
            }
            .into(),
        );
    }
    let percentage = s
        .network
        .wifi
        .active_rssi
        .filter(|_| {
            matches!(
                s.network.default_link().map(|l| l.kind),
                Some(crate::network::LinkKind::Wifi)
            )
        })
        .map(|r| crate::network::rssi_to_pct(r) as f64);
    BarLine {
        text: escape(&text),
        class,
        alt: lamp.to_string(),
        tooltip: escape(&tooltip(s)),
        percentage,
        aspect: Some(aspect(s).to_string()),
    }
}

/// How long ago, to the minute: a clock in the tooltip that moved with every
/// read would send the bar a new line for each.
fn ago(secs: f64) -> String {
    if secs < 60.0 {
        "in the last minute".into()
    } else {
        crate::text::ago(secs)
    }
}

/// How long, to the minute, for the same reason.
fn lasted(secs: f64) -> String {
    if secs < 60.0 {
        "for less than a minute".into()
    } else {
        span(secs)
    }
}

/// What each profile is doing, one line each, then openvpn3's health and
/// the clicks.
pub fn tooltip(s: &Snapshot) -> String {
    let mut lines = vec![];
    for a in &s.asks {
        lines.push(format!(
            "{} {} {}: {}",
            if a.requester.is_empty() {
                "an agent"
            } else {
                &a.requester
            },
            if a.accepted {
                "is waiting for"
            } else {
                "wants"
            },
            a.profile,
            if a.reason.is_empty() {
                "no reason given"
            } else {
                &a.reason
            }
        ));
    }
    for p in &s.profiles {
        let mut l = format!("{}: {}", p.name, p.phase.label());
        match p.phase {
            Phase::Held => {
                if let Some(at) = p.connected_at {
                    l.push_str(&format!(" {}", lasted(s.now - at)));
                }
                if let Some(dev) = p
                    .session
                    .as_ref()
                    .map(|x| x.device.as_str())
                    .filter(|d| !d.is_empty())
                {
                    l.push_str(&format!(" \u{b7} {dev}"));
                }
                if let Some(c) = &p.checks {
                    if !c.probes.is_empty() {
                        l.push_str(&format!(
                            " \u{b7} {}/{} probes ok {}",
                            c.probes.len() - c.failed(),
                            c.probes.len(),
                            ago(s.now - c.at)
                        ));
                    }
                    if let Some(d) = p.health.describe(c) {
                        l.push_str(&format!(" \u{b7} {d}"));
                    }
                }
                if p.health == Health::Unchecked {
                    l.push_str(match &p.checks {
                        None => " \u{b7} not checked yet",
                        Some(c) if c.probes.is_empty() => " \u{b7} no probes to prove it works",
                        Some(_) => " \u{b7} not proven to go through it",
                    });
                }
            }
            Phase::Off => {}
            _ => {
                if let Some(r) = &p.reason {
                    l.push_str(&format!(": {r}"));
                }
            }
        }
        lines.push(l);
    }
    for o in &s.others {
        lines.push(format!(
            "{}: {} (no profile)",
            o.config_name.rsplit('/').next().unwrap_or(&o.config_name),
            o.status.describe()
        ));
    }
    if s.doctor.broken() || s.doctor.not_installed {
        lines.push(format!("{} (tablet doctor)", s.doctor.summary()));
    }
    if let Some(e) = &s.config_error {
        lines.push(format!("config: {e}"));
    }
    if let Some(link) = s.network.default_link() {
        let mut parts = vec![];
        if let Some(spd) = link.speed_label() {
            parts.push(spd);
        }
        if let Some(ip) = link.primary_addr() {
            parts.push(ip.to_string());
        }
        if let Some(gw) = &s.network.default_gateway {
            parts.push(format!("gw {gw}"));
        }
        if link.degraded_speed
            && let Some(max) = link.max_speed_mbps
        {
            parts.push(format!("below {max} Mb/s max"));
        }
        if parts.is_empty() {
            lines.push(format!("{}: {}", link.name, link.oper.as_str()));
        } else {
            lines.push(format!("{}: {}", link.name, parts.join(" \u{b7} ")));
        }
    } else if s.network.seen_online && !s.network.online {
        lines.push("network: no default route".into());
    }
    if let Some(ssid) = &s.network.wifi.active_ssid {
        // Anyone may name a network, line breaks included.
        let mut w = format!("wi-fi: {}", crate::text::clean(ssid));
        if let Some(b) = &s.network.wifi.active_band
            && !b.is_empty()
        {
            w.push_str(&format!(" ({b})"));
        }
        if let Some(r) = s.network.wifi.active_rssi {
            w.push_str(&format!(" {r} dBm"));
        }
        lines.push(w);
    }
    if let Some(lan) = &s.network.lan {
        if let crate::network::PortalState::Captive { portal_host } = &lan.portal {
            lines.push(format!("captive portal: {portal_host}"));
        }
        if !lan.probes.is_empty() {
            let ok = lan.ok_count();
            let opt_off = lan.optional_offline();
            let active = lan.probes.len() - opt_off;
            let ago = ago(s.now - lan.at);
            if active == 0 {
                lines.push(format!("lan: {opt_off} optional offline {ago}"));
            } else if opt_off > 0 {
                lines.push(format!(
                    "lan: {ok}/{active} probes ok ({opt_off} optional offline) {ago}"
                ));
            } else {
                lines.push(format!("lan: {ok}/{active} probes ok {ago}"));
            }
        }
    }
    if s.profiles.is_empty() && s.others.is_empty() {
        lines.push("No VPN profiles yet: add one to ~/.config/tablet/config.toml".into());
    }
    lines.push("Click opens the drawer, middle-click checks".into());
    lines.join("\n")
}

/// What the bar shows while the daemon cannot be reached.
pub fn offline(cfg: &Config) -> BarLine {
    BarLine {
        text: escape(&if cfg.bar.words {
            format!("{} offline", cfg.bar.icon_off).trim().to_string()
        } else {
            cfg.bar.icon_off.clone()
        }),
        class: vec!["offline".into()],
        alt: "offline".into(),
        tooltip: "The Tablet daemon is not running, so nothing here is known.\n`tablet doctor` says why; `tablet restart` starts it.".into(),
        percentage: None,
        aspect: Some("off".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ProfileView;

    fn snap(phase: Phase) -> Snapshot {
        Snapshot {
            now: 100.0,
            profiles: vec![ProfileView {
                name: "work".into(),
                phase,
                connected_at: Some(0.0),
                reason: Some("the server refused the sign-in".into()),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    fn set_lamp(s: &mut Snapshot) {
        let (l, w) = lamp(s);
        s.lamp = l.into();
        s.word = w.into();
    }

    #[test]
    fn frost_is_for_a_tunnel_that_was_proven() {
        let mut s = snap(Phase::Held);
        assert_eq!(lamp(&s), ("unchecked", ""));
        s.profiles[0].health = Health::Good;
        assert_eq!(lamp(&s), ("held", ""));
        for (h, w) in [
            (Health::Dns, "dns"),
            (Health::Partial, "probes"),
            (Health::Failing, "probes"),
            (Health::Bypassed, "route"),
            (Health::Offline, "offline"),
        ] {
            s.profiles[0].health = h;
            assert_eq!(lamp(&s), ("degraded", w));
        }
        // A session nobody has a profile for proves nothing.
        let mut s = snap(Phase::Off);
        s.others.push(crate::openvpn::Session {
            status: crate::openvpn::Status {
                major: 2,
                minor: crate::openvpn::minor::CONN_CONNECTED,
                message: String::new(),
            },
            ..Default::default()
        });
        assert_eq!(lamp(&s), ("unchecked", ""));
    }

    #[test]
    fn a_broken_config_shows() {
        let mut s = snap(Phase::Off);
        s.config_error = Some("unknown field".into());
        set_lamp(&mut s);
        assert_eq!(s.lamp, "degraded");
        assert_eq!(line(&s, &Config::default()).text, "\u{f0319} config");
    }

    #[test]
    fn nothing_from_outside_is_markup() {
        let mut s = snap(Phase::Failed);
        s.profiles[0].reason = Some("<b>&".into());
        set_lamp(&mut s);
        let l = line(&s, &Config::default());
        assert!(l.tooltip.contains("&lt;b&gt;&amp;"), "{}", l.tooltip);
    }

    #[test]
    fn lines() {
        let cfg = Config::default();
        let mut s = snap(Phase::Held);
        s.profiles[0].health = Health::Good;
        set_lamp(&mut s);
        let l = line(&s, &cfg);
        assert_eq!(l.text, "\u{f0318}");
        assert_eq!(l.class, vec!["held"]);
        assert!(l.tooltip.starts_with("work: held 1m"));

        let mut s = snap(Phase::Failed);
        set_lamp(&mut s);
        let l = line(&s, &cfg);
        assert_eq!(l.text, "\u{f0319} failed");
        assert!(
            l.tooltip
                .contains("work: failed: the server refused the sign-in")
        );

        let mut s = snap(Phase::Starting);
        set_lamp(&mut s);
        assert_eq!(line(&s, &cfg).class, vec!["connecting", "pulse"]);

        let mut quiet = Config::default();
        quiet.bar.words = false;
        let mut s = snap(Phase::Stale);
        set_lamp(&mut s);
        assert_eq!(line(&s, &quiet).text, "\u{f0319}");
        assert_eq!(line(&s, &quiet).alt, "stale");
    }

    #[test]
    fn phases_spell_the_same_everywhere() {
        for ph in [
            Phase::Off,
            Phase::Starting,
            Phase::SignIn,
            Phase::Held,
            Phase::Reconnecting,
            Phase::Stale,
            Phase::Failed,
            Phase::Dropped,
        ] {
            assert_eq!(
                serde_json::to_string(&ph).unwrap(),
                format!("\"{}\"", ph.as_str())
            );
        }
    }

    #[test]
    fn urgency_order() {
        let mut s = snap(Phase::Held);
        s.profiles.push(ProfileView {
            name: "lab".into(),
            phase: Phase::Dropped,
            ..Default::default()
        });
        assert_eq!(lamp(&s).0, "dropped");
        s.asks.push(Default::default());
        assert_eq!(lamp(&s).0, "asking");
        let mut s = snap(Phase::Off);
        s.doctor.missing.push(("a".into(), "b".into()));
        assert_eq!(lamp(&s).0, "broken");
        // A held tunnel keeps working on the old binaries.
        let mut s = snap(Phase::Held);
        s.profiles[0].health = Health::Good;
        s.doctor.missing.push(("a".into(), "b".into()));
        assert_eq!(lamp(&s).0, "held");
        assert_eq!(lamp(&snap(Phase::Off)).0, "off");

        // Link down beats off; lan-ok shows when online; portal beats lan-ok but not failed/dropped;
        // held beats degraded Ethernet link speed.
        let mut s = snap(Phase::Off);
        s.network.seen_online = true;
        s.network.online = false;
        assert_eq!(lamp(&s), ("down", "down"));
        s.network.online = true;
        s.network.links.push(crate::network::LinkView {
            name: "eno1".into(),
            kind: crate::network::LinkKind::Ethernet,
            carrier: true,
            ..Default::default()
        });
        s.network.default_device = Some("eno1".into());
        assert_eq!(lamp(&s), ("lan-ok", ""));
        s.network.lan = Some(crate::network::LanCheck {
            portal: crate::network::PortalState::Captive {
                portal_host: "portal.example".into(),
            },
            ..Default::default()
        });
        assert_eq!(lamp(&s), ("portal", "portal"));
        s.profiles[0].phase = Phase::Dropped;
        assert_eq!(lamp(&s), ("dropped", "dropped"));
        let mut h = snap(Phase::Held);
        h.profiles[0].health = Health::Good;
        h.network.online = true;
        h.network.links.push(crate::network::LinkView {
            name: "eno1".into(),
            kind: crate::network::LinkKind::Ethernet,
            carrier: true,
            degraded_speed: true,
            ..Default::default()
        });
        assert_eq!(lamp(&h), ("held", ""));

        let mut d = snap(Phase::Off);
        d.network.online = true;
        d.network.links.push(crate::network::LinkView {
            name: "eno1".into(),
            kind: crate::network::LinkKind::Ethernet,
            carrier: true,
            degraded_speed: true,
            ..Default::default()
        });
        d.network.default_device = Some("eno1".into());
        let (l, w) = lamp(&d);
        d.lamp = l.into();
        d.word = w.into();
        assert_eq!(d.lamp, "degraded");
        assert_eq!(aspect(&d), "eth");
    }

    #[test]
    fn optional_lan_probes_do_not_degrade_lamp_or_tooltip_counts() {
        let mut s = snap(Phase::Off);
        s.network.online = true;
        s.network.links.push(crate::network::LinkView {
            name: "eno1".into(),
            kind: crate::network::LinkKind::Ethernet,
            carrier: true,
            ..Default::default()
        });
        s.network.default_device = Some("eno1".into());
        s.network.lan = Some(crate::network::LanCheck {
            at: 90.0,
            probes: vec![
                crate::checks::Probe {
                    target: "192.0.2.1:53".into(),
                    ok: true,
                    ms: 1,
                    ..Default::default()
                },
                crate::checks::Probe {
                    target: "192.0.2.60:22".into(),
                    ok: false,
                    optional: true,
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        assert_eq!(lamp(&s), ("lan-ok", ""));
        assert!(tooltip(&s).contains("lan: 1/1 probes ok (1 optional offline) in the last minute"));

        // When a VPN is held, an offline optional LAN probe still leaves it held.
        s.profiles[0].phase = Phase::Held;
        s.profiles[0].health = Health::Good;
        assert_eq!(lamp(&s), ("held", ""));

        // When the optional probe comes online, it counts in the normal ok total.
        s.profiles[0].phase = Phase::Off;
        s.network.lan.as_mut().unwrap().probes[1].ok = true;
        assert_eq!(lamp(&s), ("lan-ok", ""));
        assert!(tooltip(&s).contains("lan: 2/2 probes ok in the last minute"));

        // A required probe failure still degrades the lamp, while optional offline is noted.
        let probes = &mut s.network.lan.as_mut().unwrap().probes;
        probes[0].ok = false;
        probes[1].ok = false;
        assert_eq!(lamp(&s), ("degraded", "lan"));
        assert!(tooltip(&s).contains("lan: 0/1 probes ok (1 optional offline) in the last minute"));

        // Only optional probes, all offline: calm lamp and clear tooltip text.
        s.network.lan.as_mut().unwrap().probes = vec![crate::checks::Probe {
            target: "192.0.2.60:22".into(),
            ok: false,
            optional: true,
            ..Default::default()
        }];
        assert_eq!(lamp(&s), ("lan-ok", ""));
        assert!(tooltip(&s).contains("lan: 1 optional offline in the last minute"));
    }

    #[test]
    fn a_network_cannot_write_lines_of_its_own() {
        let mut s = snap(Phase::Off);
        s.network.wifi.active_ssid = Some("cafe\nwork: held 3h".into());
        set_lamp(&mut s);
        let t = tooltip(&s);
        assert!(!t.lines().any(|l| l == "work: held 3h"), "{t}");
    }
}
