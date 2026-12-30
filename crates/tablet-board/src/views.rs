//! Unified network drawer views for `tablet-board`, built from the
//! shared `bar_anchor::kit` primitives (`k-*` classes over `@ba_*` tokens
//! and `bar_anchor::look::Ink`): captive portal banner, Ethernet/Wi-Fi link
//! cards, 2-line Wi-Fi picker with inline `PasswordEntry`, hybrid Pango+Cairo
//! split-tunnel topology map, urgency-ordered Checks matrix, interactive
//! `tablet why` trace card, and Doctor stack card.

use crate::drawer::Board;
use bar_anchor::kit::{self, Emphasis, FlowEdge, Mark};
use bar_anchor::look::Ink;
use bar_anchor::widgets::Status;
use gtk::prelude::*;
use std::rc::Rc;
use tablet_core::config::Config;
use tablet_core::model::{Phase, Snapshot};
use tablet_core::network::{
    LinkCounters, LinkKind, LinkView, PortalState, WifiNetwork, WifiSecurity, rssi_to_pct,
};
use tablet_core::protocol::{Request, SecretString};
use tablet_core::route::TraceReport;
use tablet_core::text::{bytes, hhmm};
use tablet_core::view::{self, CardTone};

fn map_tone(t: CardTone) -> Status {
    match t {
        CardTone::Go => Status::Go,
        CardTone::Caution => Status::Caution,
        CardTone::Burn => Status::Burn,
        CardTone::Stop => Status::Stop,
        CardTone::Frost => Status::Frost,
        CardTone::Idle => Status::Idle,
    }
}

/// Crisp 3-arc Cairo Wi-Fi signal-strength glyph colored from `Ink::of(area)`.
fn wifi_signal(rssi_dbm: i32, tone: Status, portal: bool) -> gtk::DrawingArea {
    let area = gtk::DrawingArea::new();
    area.set_content_width(18);
    area.set_content_height(15);
    area.set_valign(gtk::Align::Center);
    area.set_accessible_role(gtk::AccessibleRole::Img);
    let bars = if rssi_dbm >= -55 {
        3
    } else if rssi_dbm >= -68 {
        2
    } else if rssi_dbm >= -80 {
        1
    } else {
        0
    };
    let desc = if portal {
        format!("Wi-Fi signal {bars} of 3 bars, {rssi_dbm} dBm, captive portal")
    } else {
        format!("Wi-Fi signal {bars} of 3 bars, {rssi_dbm} dBm")
    };
    area.update_property(&[gtk::accessible::Property::Label(&desc)]);
    area.set_draw_func(move |area, cr, w, h| {
        let ink = Ink::of(area);
        let lit = if portal {
            ink.burn
        } else {
            tone.mark_ink(&ink)
        };
        let dim = ink.border;
        let cx = w as f64 * 0.5;
        let cy = h as f64 - 2.4;
        let a0 = -std::f64::consts::FRAC_PI_4 * 3.0;
        let a1 = -std::f64::consts::FRAC_PI_4;

        cr.set_line_cap(gtk::cairo::LineCap::Round);
        cr.set_line_width(1.65);

        for (i, r) in [(1, 4.1), (2, 7.2), (3, 10.3)] {
            let (col, alpha) = if bars >= i { (lit, 0.96) } else { (dim, 0.45) };
            cr.set_source_rgba(col.0, col.1, col.2, alpha);
            cr.new_sub_path();
            cr.arc(cx, cy, r, a0, a1);
            let _ = cr.stroke();
        }
        let (dot_col, dot_alpha) = if bars > 0 || portal {
            (lit, 0.98)
        } else {
            (dim, 0.65)
        };
        cr.set_source_rgba(dot_col.0, dot_col.1, dot_col.2, dot_alpha);
        cr.arc(cx, cy, 1.35, 0.0, std::f64::consts::TAU);
        let _ = cr.fill();

        if portal {
            cr.set_source_rgba(ink.burn.0, ink.burn.1, ink.burn.2, 0.98);
            cr.arc(w as f64 - 2.6, 2.8, 2.1, 0.0, std::f64::consts::TAU);
            let _ = cr.fill();
        }
    });
    area
}

/// Captive portal card shown at the top of `Now` when a portal intercepts traffic.
/// `Open portal sign-in` is filled primary ONLY when it matches `view::primary`.
pub fn portal_card(d: &Rc<Board>, s: &Snapshot) -> Option<gtk::Box> {
    let lan = s.network.lan.as_ref()?;
    let PortalState::Captive { portal_host } = &lan.portal else {
        return None;
    };
    let c = kit::card(Some(Status::Burn), Emphasis::Tint);
    let badge = kit::badge("SIGN IN REQUIRED", Some(Status::Burn));
    c.append(&kit::heading(
        "CAPTIVE PORTAL",
        Some(badge.upcast_ref()),
        Some(Status::Burn),
    ));
    c.append(&kit::wrapped(
        &format!("Network check was redirected to {portal_host}."),
        &["reason"],
    ));
    let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    btns.add_css_class("actions");
    let portal_is_primary = view::primary(s).is_some_and(|a| a.request == Request::OpenPortal);
    if s.network.portal_page {
        btns.append(&d.net_button(
            "net:portal:open",
            "Open portal sign-in",
            Request::OpenPortal,
            portal_is_primary,
            None,
        ));
    }
    btns.append(&d.net_button(
        "net:portal:recheck",
        "Re-check",
        Request::CheckNetwork,
        false,
        None,
    ));
    c.append(&btns);
    Some(c)
}

/// Physical link cards and neutral egress strip rendered beneath VPN cards on `Now`.
pub fn now_network_cards(d: &Rc<Board>, s: &Snapshot, cfg: &Config) -> Vec<gtk::Box> {
    let mut out = vec![];
    let any_vpn_up = s.profiles.iter().any(|p| p.phase.up());
    for link in s
        .network
        .links
        .iter()
        .filter(|l| l.kind == LinkKind::Ethernet)
    {
        let ctone = view::ethernet_tone(link, s.network.lan.as_ref(), s.network.online);
        let tone = map_tone(ctone);
        let emphasis = match ctone {
            CardTone::Caution | CardTone::Burn | CardTone::Stop => Emphasis::Tint,
            CardTone::Go if !any_vpn_up => Emphasis::Outline,
            _ => Emphasis::Quiet,
        };
        let c = kit::card(Some(tone), emphasis);
        let badge_txt = match ctone {
            CardTone::Burn => "PORTAL".to_string(),
            CardTone::Caution if link.degraded_speed => format!(
                "{} / {} MAX",
                link.speed_label().unwrap_or_default(),
                link.max_speed_mbps.unwrap_or(0)
            ),
            CardTone::Caution => "LAN DEGRADED".to_string(),
            CardTone::Go => {
                let mut bits = vec!["UP".to_string()];
                if let Some(spd) = link.speed_label() {
                    bits.push(spd);
                }
                if let Some(dup) = &link.duplex {
                    bits.push(dup.to_uppercase());
                }
                bits.join(" \u{b7} ")
            }
            CardTone::Stop => "LINK DOWN".to_string(),
            _ => "NO CARRIER".to_string(),
        };
        let kicker = match &link.driver {
            Some(drv) => format!("ETHERNET \u{b7} {}", drv.to_uppercase()),
            None => "ETHERNET".into(),
        };
        let badge = kit::badge(&badge_txt, Some(tone));
        c.append(&kit::heading(&kicker, Some(badge.upcast_ref()), Some(tone)));

        let top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let name = kit::label(&link.name, &["card-title", "mono"]);
        name.set_hexpand(true);
        top.append(&name);
        let mut sub_bits = vec![];
        if let Some(addr) = link.primary_addr() {
            sub_bits.push(addr.to_string());
        }
        if link.default_route
            && let Some(gw) = &s.network.default_gateway
        {
            sub_bits.push(format!("gw {gw}"));
        }
        if !sub_bits.is_empty() {
            let sub = kit::ellipsized(
                &sub_bits.join(" \u{b7} "),
                &["dim", "mono", "k-sub"],
                gtk::pango::EllipsizeMode::End,
            );
            top.append(&sub);
        }
        c.append(&top);

        if let Some(lan) = &s.network.lan
            && !lan.probes.is_empty()
            && link.default_route
        {
            let well = gtk::Box::new(gtk::Orientation::Vertical, 0);
            well.add_css_class("k-well-strip");
            let chips: Vec<gtk::Widget> = lan
                .probes
                .iter()
                .map(|pr| {
                    let chip = gtk::Box::new(gtk::Orientation::Horizontal, 4);
                    chip.add_css_class("k-peer-chip");
                    let short = view::probe_display_name(&pr.target, &cfg.network.peers);
                    let opt_off = !pr.ok
                        && (pr.optional || view::is_optional_probe(&pr.target, &cfg.network.peers));
                    let lbl = kit::label(
                        &short,
                        if opt_off {
                            &["k-peer-text", "k-idle"]
                        } else {
                            &["k-peer-text"]
                        },
                    );
                    let (mark_txt, mark_cls) = if pr.ok {
                        (format!("{}ms \u{2713}", pr.ms), "k-go")
                    } else if opt_off {
                        ("off".into(), "k-idle")
                    } else {
                        ("\u{2717}".into(), "k-stop")
                    };
                    let m = kit::label(&mark_txt, &["k-peer-text", "num", mark_cls]);
                    chip.append(&lbl);
                    chip.append(&m);
                    chip.upcast::<gtk::Widget>()
                })
                .collect();
            well.append(&kit::badge_row(chips));
            c.append(&well);
        }

        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        btns.add_css_class("actions");
        btns.append(&d.net_button(
            "net:lan:check",
            "Check LAN",
            Request::CheckNetwork,
            false,
            None,
        ));
        if link.managed_by == "networkd" {
            btns.append(&d.net_button(
                &format!("net:renew:{}", link.name),
                "Renew DHCP",
                Request::LinkRenew {
                    device: link.name.clone(),
                },
                false,
                None,
            ));
        }
        if let Some(metric) = link.metric {
            let meta = kit::label(
                &format!("metric {metric} \u{b7} mtu {}", link.mtu),
                &["dim", "mono", "k-sub"],
            );
            meta.set_hexpand(true);
            meta.set_xalign(1.0);
            btns.append(&meta);
        }
        c.append(&btns);
        out.push(c);
    }

    // Wi-Fi summary card on Now tab.
    let w = &s.network.wifi;
    if w.device.is_some() || s.network.links.iter().any(|l| l.kind == LinkKind::Wifi) {
        let dev = w
            .device
            .as_deref()
            .or_else(|| {
                s.network
                    .links
                    .iter()
                    .find(|l| l.kind == LinkKind::Wifi)
                    .map(|l| l.name.as_str())
            })
            .unwrap_or("wlan");
        let on_default = s.network.default_device.as_deref() == Some(dev);
        let ctone = view::wifi_tone(w, s.network.lan.as_ref(), on_default);
        let tone = map_tone(ctone);
        let status_lbl = view::wifi_status_label(w, s.network.lan.as_ref(), on_default);
        let emphasis = match ctone {
            CardTone::Burn | CardTone::Caution => Emphasis::Tint,
            _ => Emphasis::Quiet,
        };
        let c = kit::card(Some(tone), emphasis);
        let badge_txt = match (ctone, w.active_rssi) {
            (CardTone::Go, Some(rssi)) => format!("{status_lbl} \u{b7} {rssi} dBm"),
            _ => status_lbl.to_string(),
        };
        let badge = kit::badge(&badge_txt, Some(tone));
        c.append(&kit::heading(
            &format!("WI-FI \u{b7} {}", w.backend.to_uppercase()),
            Some(badge.upcast_ref()),
            Some(tone),
        ));

        let mid = gtk::Box::new(gtk::Orientation::Horizontal, 7);
        if let Some(ssid) = w.active_ssid.as_deref() {
            let portal = on_default
                && s.network
                    .lan
                    .as_ref()
                    .is_some_and(|l| l.portal.is_captive());
            let sig = wifi_signal(w.active_rssi.unwrap_or(-70), tone, portal);
            mid.append(&sig);
            let t = kit::ellipsized(
                ssid,
                &["card-title", "mono"],
                gtk::pango::EllipsizeMode::End,
            );
            t.set_hexpand(true);
            mid.append(&t);
            if let Some(band) = w.active_band.as_deref() {
                mid.append(&kit::badge(band, Some(Status::Idle)));
            }
        } else {
            let line = if w.backend == "none" {
                format!("{dev} \u{b7} install iwd or NetworkManager for control")
            } else {
                format!(
                    "{dev} \u{b7} rfkill {}",
                    if w.rfkill_blocked {
                        "blocked"
                    } else {
                        "unblocked"
                    }
                )
            };
            mid.append(&kit::label(&line, &["dim", "mono", "k-sub"]));
        }
        c.append(&mid);

        if w.backend != "none" {
            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            let confirm = w
                .powered
                .then_some(("wifi:power:off", "Press again to disable Wi-Fi"));
            btns.append(&d.net_button(
                "wifi:power",
                if w.powered {
                    "Disable Wi-Fi"
                } else {
                    "Enable Wi-Fi"
                },
                Request::WifiPower {
                    enabled: !w.powered,
                },
                false,
                confirm,
            ));
            let open_wifi = gtk::Button::with_label("Open Wi-Fi");
            open_wifi.set_widget_name("wifi:open");
            open_wifi.set_focus_on_click(false);
            let bd = d.clone();
            d.register_drawn("wifi:open");
            open_wifi.connect_clicked(move |_| {
                if bd.settled("wifi:open") && !bd.cancels_first_press(None) {
                    bd.open_wifi_tab();
                }
            });
            btns.append(&open_wifi);
            c.append(&btns);
        }
        out.push(c);
    }

    // Neutral default egress info strip (LLMNR/mDNS live in Doctor).
    if s.network.online {
        let strip = gtk::Box::new(gtk::Orientation::Horizontal, 7);
        strip.add_css_class("k-strip");
        let dev = s.network.default_device.as_deref().unwrap_or("link");
        let outside_count: usize = cfg.profiles.iter().map(|p| p.outside.len()).sum();
        let pill = kit::badge("EGRESS", Some(Status::Idle));
        pill.set_valign(gtk::Align::Center);
        strip.append(&pill);
        let msg = if outside_count > 0 {
            format!("Default via {dev} (non-VPN) \u{b7} {outside_count} outside rule(s)")
        } else {
            format!("Default via {dev} (non-VPN)")
        };
        let lbl = kit::wrapped(&msg, &["mono", "k-sub"]);
        lbl.set_hexpand(true);
        strip.append(&lbl);
        out.push(strip);
    }
    out
}

/// Renders the `Wi-Fi` tab with real `gtk::Switch` radio control, live match
/// count, 2-line AP rows with Cairo signal arcs, direct-join for saved networks,
/// inline `PasswordEntry` prompt, and hidden network form.
pub fn render_wifi(d: &Rc<Board>, content: &gtk::Box, s: &Snapshot) {
    let w = &s.network.wifi;
    if w.backend == "none" {
        d.clear_wifi_state_quiet();
        let c = kit::card(Some(Status::Idle), Emphasis::Quiet);
        let badge = kit::badge("UNAVAILABLE", Some(Status::Idle));
        c.append(&kit::heading(
            "WI-FI BACKEND",
            Some(badge.upcast_ref()),
            Some(Status::Idle),
        ));
        c.append(&kit::wrapped(
            "No Wi-Fi control daemon is running. Install and start iwd (for systemd-networkd) or NetworkManager to scan and join networks from Tablet.",
            &["dim", "reason"],
        ));
        content.append(&c);
        return;
    }

    // Radio control bar with real Switch + Scan/Hidden buttons.
    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    bar.add_css_class("k-radio-bar");
    let dev = w.device.as_deref().unwrap_or("wlan");
    let online = d.is_online();
    let (sw_row, radio_handle) = kit::switch_row(
        "wifi:radio",
        dev,
        Some(&format!("({})", w.backend)),
        w.powered,
        online,
        {
            let d = d.clone();
            move |want| {
                d.toggle_wifi_radio(want);
            }
        },
    );
    d.register_drawn("wifi:radio");
    sw_row.set_hexpand(true);
    bar.append(&sw_row);
    let act_box = gtk::Box::new(gtk::Orientation::Horizontal, 5);
    act_box.add_css_class("actions");
    act_box.append(&d.net_button("wifi:scan", "Scan", Request::WifiScan, false, None));
    let hidden_btn = gtk::Button::with_label("Hidden");
    hidden_btn.set_widget_name("wifi:hidden");
    hidden_btn.set_focus_on_click(false);
    hidden_btn.set_sensitive(online);
    {
        let bd = d.clone();
        d.register_drawn("wifi:hidden");
        hidden_btn.connect_clicked(move |_| {
            if bd.settled("wifi:hidden") && !bd.cancels_first_press(None) {
                bd.toggle_hidden_wifi();
            }
        });
    }
    act_box.append(&hidden_btn);
    bar.append(&act_box);
    content.append(&bar);

    // Hidden network join form lives above the filter so filtering never tears it down.
    if d.wifi_hidden_open() {
        d.register_drawn("wifi:hidden:join");
        d.register_drawn("wifi:hidden:cancel");
    }
    if d.wifi_hidden_open()
        && let Some((form, join)) = d.wifi_hidden_form()
    {
        join.set_sensitive(online);
        content.append(&form);
    } else if d.wifi_hidden_open() {
        let hc = kit::card(None, Emphasis::Selected);
        let badge = kit::badge("HIDDEN", Some(Status::Frost));
        hc.append(&kit::heading(
            "JOIN HIDDEN NETWORK",
            Some(badge.upcast_ref()),
            Some(Status::Frost),
        ));
        let ssid_in = gtk::Entry::new();
        ssid_in.set_placeholder_text(Some("Network name (SSID)"));
        let sec_dd = gtk::DropDown::from_strings(&["WPA2", "WPA3", "Open"]);
        sec_dd.set_selected(0);
        let pw_in = gtk::PasswordEntry::new();
        pw_in.set_show_peek_icon(true);
        pw_in.set_placeholder_text(Some("Passphrase (optional)"));
        let auto_chk = gtk::CheckButton::with_label("Auto-connect");
        auto_chk.set_active(true);
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        btns.add_css_class("actions");
        let join = gtk::Button::with_label("Join hidden");
        join.set_widget_name("wifi:hidden:join");
        join.set_focus_on_click(false);
        join.set_sensitive(online);
        join.add_css_class("primary");
        let submit_hidden: Rc<dyn Fn()> = {
            let bd = d.clone();
            let s_in = ssid_in.downgrade();
            let sec_in = sec_dd.downgrade();
            let p_in = pw_in.downgrade();
            let a_chk = auto_chk.downgrade();
            Rc::new(move || {
                if !bd.is_online() {
                    return;
                }
                let (Some(s_in), Some(sec_in), Some(p_in), Some(a_chk)) = (
                    s_in.upgrade(),
                    sec_in.upgrade(),
                    p_in.upgrade(),
                    a_chk.upgrade(),
                ) else {
                    return;
                };
                let ssid = s_in.text().trim().to_string();
                if ssid.is_empty() {
                    return;
                }
                let security = match sec_in.selected() {
                    1 => "wpa3",
                    2 => "open",
                    _ => "wpa2",
                };
                let raw_pw = String::from(p_in.text());
                p_in.set_text("");
                let passphrase = if security == "open" || raw_pw.is_empty() {
                    None
                } else {
                    Some(SecretString::new(raw_pw))
                };
                bd.send_req(Request::WifiConnect {
                    ssid,
                    passphrase,
                    security: Some(security.into()),
                    hidden: true,
                    auto_connect: a_chk.is_active(),
                });
                bd.toggle_hidden_wifi();
            })
        };
        {
            let bd = d.clone();
            let sh = submit_hidden.clone();
            join.connect_clicked(move |_| {
                if bd.settled("wifi:hidden:join") && !bd.cancels_first_press(None) {
                    sh();
                }
            });
        }
        {
            let p_in = pw_in.downgrade();
            ssid_in.connect_activate(move |_| {
                if let Some(p_in) = p_in.upgrade() {
                    p_in.grab_focus();
                }
            });
        }
        {
            let sh = submit_hidden;
            pw_in.connect_activate(move |_| sh());
        }
        let cancel = gtk::Button::with_label("Cancel");
        cancel.set_widget_name("wifi:hidden:cancel");
        cancel.set_focus_on_click(false);
        {
            let bd = d.clone();
            let s_in = ssid_in.downgrade();
            let p_in = pw_in.downgrade();
            cancel.connect_clicked(move |_| {
                if !bd.settled("wifi:hidden:cancel") || bd.cancels_first_press(None) {
                    return;
                }
                if let Some(s_in) = s_in.upgrade() {
                    s_in.set_text("");
                }
                if let Some(p_in) = p_in.upgrade() {
                    p_in.set_text("");
                }
                bd.toggle_hidden_wifi();
            });
        }
        btns.append(&join);
        btns.append(&cancel);
        hc.append(&ssid_in);
        hc.append(&sec_dd);
        hc.append(&pw_in);
        hc.append(&auto_chk);
        hc.append(&btns);
        content.append(&hc);
        d.set_wifi_hidden_form(&hc, &join);
        if d.take_wifi_focus_form() {
            ssid_in.grab_focus();
        }
    }

    // Filter row with live match count pill.
    let filter_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let filter_entry = gtk::SearchEntry::new();
    filter_entry.set_placeholder_text(Some("Filter networks..."));
    filter_entry.set_hexpand(true);
    filter_entry.set_text(&d.wifi_filter());
    let count_badge = kit::badge("0 found", Some(Status::Idle));
    filter_row.append(&filter_entry);
    filter_row.append(&count_badge);
    let list_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
    {
        let bd = d.clone();
        let lb = list_box.clone();
        let cb = count_badge.clone();
        filter_entry.connect_search_changed(move |e| {
            let q = e.text().to_string();
            // It tells a moment late: of one that closing took away, too.
            if q == bd.wifi_filter() || !bd.is_wifi_filter(e) {
                return;
            }
            bd.set_wifi_filter_raw(q);
            if let Some(snap) = bd.current_snap() {
                // Preserve any half-typed passphrase while filtering if the AP remains visible.
                bd.stash_wifi_pw_draft();
                bd.before_rebuild();
                bar_anchor::widgets::clear(&lb);
                populate_wifi_list(&bd, &lb, &cb, &snap);
                bd.sync_footer();
            }
        });
    }
    content.append(&filter_row);
    // Append list_box before populating so grab_focus runs on rooted widgets.
    content.append(&list_box);
    populate_wifi_list(d, &list_box, &count_badge, s);
    let _ = d.take_wifi_focus_form();
    d.set_wifi_widgets(list_box, radio_handle, count_badge, filter_entry);
}

/// Refreshes the Wi-Fi radio switch, match count, and network list in place
/// without disturbing filter entry focus or the hidden network form.
pub fn refresh_wifi_in_place(d: &Rc<Board>, s: &Snapshot) {
    d.sync_wifi_radio(s.network.wifi.powered, d.is_online());
    if let (Some(lb), Some(cb)) = (d.wifi_list_widget(), d.wifi_count_widget()) {
        d.stash_wifi_pw_draft();
        d.before_rebuild();
        let focused = d.save_and_clear_focus_in(&lb);
        bar_anchor::widgets::clear(&lb);
        populate_wifi_list(d, &lb, &cb, s);
        d.restore_focus_in(&lb, focused);
    }
}

fn populate_wifi_list(d: &Rc<Board>, content: &gtk::Box, count_badge: &gtk::Label, s: &Snapshot) {
    d.set_wifi_pw(None);
    d.set_wifi_auto(None);
    d.clear_tickers();
    let w = &s.network.wifi;
    let online = d.is_online();
    let filter = d.wifi_filter().to_ascii_lowercase();
    let selected = d.wifi_selected();
    let mut rendered_selected = false;
    let visible: Vec<&WifiNetwork> = w
        .networks
        .iter()
        .filter(|n| filter.is_empty() || n.ssid.to_ascii_lowercase().contains(&filter))
        .collect();
    count_badge.set_text(&format!("{} found", visible.len()));

    if visible.is_empty() {
        if selected.is_some() {
            d.clear_wifi_selected_quiet();
        }
        let c = kit::card(Some(Status::Idle), Emphasis::Quiet);
        let empty_msg = if !w.powered {
            "Wi-Fi radio is off.".into()
        } else if !filter.is_empty() {
            format!("No networks match \"{}\".", d.wifi_filter())
        } else {
            "No networks found yet. Click Scan to search.".into()
        };
        c.append(&kit::wrapped(&empty_msg, &["dim", "reason"]));
        content.append(&c);
        return;
    }

    let action_group = gtk::SizeGroup::new(gtk::SizeGroupMode::Horizontal);
    let on_default = w
        .device
        .as_deref()
        .is_some_and(|dev| s.network.default_device.as_deref() == Some(dev));

    for net in visible {
        let is_sel = d.is_wifi_selected(net);
        // Two networks may share a name, and then their buttons must not.
        let twin = w.networks.iter().filter(|o| o.ssid == net.ssid).count() > 1;
        let id = if twin {
            format!("{}:{}", net.ssid, net.security.slug())
        } else {
            net.ssid.clone()
        };
        if net.connected {
            let ctone = view::wifi_tone(w, s.network.lan.as_ref(), on_default);
            let tone = map_tone(ctone);
            let status_txt = view::wifi_status_label(w, s.network.lan.as_ref(), on_default);
            let portal = on_default
                && s.network
                    .lan
                    .as_ref()
                    .is_some_and(|l| l.portal.is_captive());
            let emphasis = if matches!(ctone, CardTone::Burn | CardTone::Caution) {
                Emphasis::Tint
            } else {
                Emphasis::Outline
            };
            let c = kit::card(Some(tone), emphasis);
            let top = gtk::Box::new(gtk::Orientation::Horizontal, 7);
            top.append(&wifi_signal(net.rssi_dbm, tone, portal));
            let title = kit::ellipsized(
                &net.ssid,
                &["card-title", "mono"],
                gtk::pango::EllipsizeMode::End,
            );
            title.set_hexpand(true);
            top.append(&title);
            let pct = rssi_to_pct(net.rssi_dbm);
            top.append(&kit::label(
                &format!("{} dBm ({pct}%)", net.rssi_dbm),
                &["k-row-val", "num", kit::tone_class(Some(tone))],
            ));
            c.append(&top);

            let mut badges: Vec<gtk::Widget> = vec![kit::badge(status_txt, Some(tone)).upcast()];
            if !net.band.is_empty() {
                badges.push(kit::badge(&net.band, Some(Status::Frost)).upcast());
            }
            badges.push(kit::badge(net.security.label(), None).upcast());
            if let Some(rate) = w.active_rate_mbps {
                let b = kit::badge(&format!("{rate} Mb/s"), Some(Status::Idle));
                d.keep_current(&b, |s| {
                    Some(format!("{} Mb/s", s.network.wifi.active_rate_mbps?))
                });
                badges.push(b.upcast());
            }
            if net.auto_connect {
                badges.push(kit::badge("Auto", Some(Status::Go)).upcast());
            }
            c.append(&kit::badge_row(badges));

            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            btns.append(&d.net_button(
                "wifi:disc",
                "Disconnect",
                Request::WifiDisconnect,
                false,
                None,
            ));
            if net.saved {
                let key = format!("wifi:forget:{id}");
                let prompt = format!("Press again to forget {}", net.ssid);
                btns.append(&d.net_button(
                    &key,
                    "Forget",
                    Request::WifiForget {
                        ssid: net.ssid.clone(),
                    },
                    false,
                    Some((&key, &prompt)),
                ));
            }
            c.append(&btns);
            content.append(&c);
        } else if is_sel {
            rendered_selected = true;
            let c = kit::card(None, Emphasis::Selected);
            let top = gtk::Box::new(gtk::Orientation::Horizontal, 7);
            top.append(&wifi_signal(net.rssi_dbm, Status::Frost, net.portal));
            let title = kit::ellipsized(
                &net.ssid,
                &["card-title", "mono"],
                gtk::pango::EllipsizeMode::End,
            );
            title.set_hexpand(true);
            top.append(&title);
            top.append(&kit::label(
                &format!("{} dBm", net.rssi_dbm),
                &["k-row-val", "dim", "num"],
            ));
            c.append(&top);

            let mut badges: Vec<gtk::Widget> = vec![];
            if !net.band.is_empty() {
                badges.push(kit::badge(&net.band, Some(Status::Frost)).upcast());
            }
            badges.push(kit::badge(net.security.label(), None).upcast());
            if net.saved {
                badges.push(kit::badge("Saved", Some(Status::Go)).upcast());
            } else if net.security.asks() {
                badges.push(kit::badge("Passphrase required", Some(Status::Caution)).upcast());
            }
            c.append(&kit::badge_row(badges));

            let blocked_enterprise = net.security == WifiSecurity::Enterprise && !net.saved;
            let need_pw = !net.saved && net.security.asks();
            let mut focus_pw: Option<gtk::PasswordEntry> = None;
            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            let mut clear_pw: Option<gtk::glib::WeakRef<gtk::PasswordEntry>> = None;
            if blocked_enterprise {
                c.append(&kit::wrapped(
                    "802.1X Enterprise requires backend profile setup.",
                    &["dim", "reason"],
                ));
            } else {
                let pw_in = gtk::PasswordEntry::new();
                pw_in.set_show_peek_icon(true);
                pw_in.set_placeholder_text(Some("Passphrase"));
                if let Some(draft) = d.take_wifi_pw_draft() {
                    pw_in.set_text(draft.as_str());
                }
                let auto_chk = gtk::CheckButton::with_label("Auto-connect");
                auto_chk.set_active(d.take_wifi_auto_draft().unwrap_or(true));
                if need_pw {
                    c.append(&pw_in);
                    c.append(&auto_chk);
                    c.append(&kit::wrapped(
                        "Sent straight to the backend Agent over D-Bus; never logged or stored by Tablet.",
                        &["dim", "reason"],
                    ));
                    d.set_wifi_auto(Some(auto_chk.clone()));
                    focus_pw = Some(pw_in.clone());
                    clear_pw = Some(pw_in.downgrade());
                }
                let submit_sel: Rc<dyn Fn()> = {
                    let bd = d.clone();
                    let ssid = net.ssid.clone();
                    let sec = net.security;
                    let p_in = pw_in.downgrade();
                    let a_chk = auto_chk.downgrade();
                    Rc::new(move || {
                        if !bd.is_online() {
                            return;
                        }
                        let passphrase = if need_pw {
                            p_in.upgrade().and_then(|p| {
                                let raw = String::from(p.text());
                                p.set_text("");
                                (!raw.is_empty()).then(|| SecretString::new(raw))
                            })
                        } else {
                            None
                        };
                        let auto_connect = a_chk.upgrade().is_none_or(|c| c.is_active());
                        bd.send_req(Request::WifiConnect {
                            ssid: ssid.clone(),
                            passphrase,
                            security: Some(sec.slug().into()),
                            hidden: false,
                            auto_connect,
                        });
                        bd.set_wifi_selected(None);
                    })
                };
                if need_pw {
                    let ss = submit_sel.clone();
                    pw_in.connect_activate(move |_| ss());
                }
                let go = gtk::Button::with_label("Connect");
                go.set_widget_name(&format!("wifi:connect:{id}"));
                go.set_focus_on_click(false);
                go.set_sensitive(online);
                go.add_css_class("primary");
                let bd = d.clone();
                let key = format!("wifi:connect:{id}");
                d.register_drawn(&key);
                go.connect_clicked(move |_| {
                    if bd.settled(&key) && !bd.cancels_first_press(None) {
                        submit_sel();
                    }
                });
                btns.append(&go);
            }
            let cancel = gtk::Button::with_label("Cancel");
            let key = format!("wifi:cancel:{id}");
            cancel.set_widget_name(&key);
            d.register_drawn(&key);
            cancel.set_focus_on_click(false);
            {
                let bd = d.clone();
                let cpw = clear_pw.clone();
                cancel.connect_clicked(move |_| {
                    if !bd.settled(&key) || bd.cancels_first_press(None) {
                        return;
                    }
                    if let Some(p) = cpw.as_ref().and_then(|w| w.upgrade()) {
                        p.set_text("");
                    }
                    bd.set_wifi_selected(None);
                });
            }
            btns.append(&cancel);
            if net.saved {
                let forget = gtk::Button::with_label("Forget");
                let key = format!("wifi:forget:{id}");
                let prompt = format!("Press again to forget {}", net.ssid);
                forget.set_widget_name(&key);
                forget.set_focus_on_click(false);
                forget.set_sensitive(online);
                d.register_drawn(&key);
                let bd = d.clone();
                let ssid = net.ssid.clone();
                let key_c = key.clone();
                let cpw = clear_pw;
                forget.connect_clicked(move |_| {
                    if !bd.settled(&key_c)
                        || bd.cancels_first_press(Some(&key_c))
                        || bd.just_pressed(&key_c)
                        || !bd.confirm_again(&key_c, &prompt)
                    {
                        return;
                    }
                    if let Some(p) = cpw.as_ref().and_then(|w| w.upgrade()) {
                        p.set_text("");
                    }
                    bd.send_req(Request::WifiForget { ssid: ssid.clone() });
                    bd.set_wifi_selected(None);
                });
                btns.append(&forget);
            }
            c.append(&btns);
            content.append(&c);
            if let Some(p) = focus_pw {
                d.set_wifi_pw(Some(p.clone()));
                if d.take_wifi_focus_form() {
                    p.grab_focus();
                    // After what is typed already, not over it.
                    p.set_position(-1);
                }
            }
        } else {
            let lead_tone = if net.portal {
                Status::Burn
            } else if net.rssi_dbm >= -60 {
                Status::Go
            } else {
                Status::Idle
            };
            let sig = wifi_signal(net.rssi_dbm, lead_tone, net.portal);
            let mut badges: Vec<gtk::Widget> = vec![];
            if !net.band.is_empty() {
                badges.push(kit::badge(&net.band, Some(Status::Idle)).upcast());
            }
            badges.push(kit::badge(net.security.label(), None).upcast());
            if net.saved {
                badges.push(kit::badge("Saved", Some(Status::Go)).upcast());
            }
            if net.portal {
                badges.push(kit::badge("PORTAL", Some(Status::Burn)).upcast());
            }

            let direct_join =
                net.saved || matches!(net.security, WifiSecurity::Open | WifiSecurity::Owe);
            let action_top: gtk::Widget = if direct_join {
                let b = d.net_button(
                    &format!("wifi:join:{id}"),
                    "Join",
                    Request::WifiConnect {
                        ssid: net.ssid.clone(),
                        passphrase: None,
                        security: Some(net.security.slug().into()),
                        hidden: false,
                        auto_connect: net.auto_connect || net.saved,
                    },
                    false,
                    None,
                );
                b.add_css_class("flat-chip");
                b.upcast()
            } else {
                let pick = gtk::Button::with_label("Select");
                pick.set_widget_name(&format!("wifi:join:{id}"));
                pick.set_focus_on_click(false);
                pick.set_sensitive(online);
                pick.add_css_class("flat-chip");
                let bd = d.clone();
                let net = net.clone();
                let key = format!("wifi:join:{id}");
                d.register_drawn(&key);
                pick.connect_clicked(move |_| {
                    if bd.settled(&key) && !bd.cancels_first_press(None) {
                        bd.select_wifi(&net);
                    }
                });
                pick.upcast()
            };

            let forget_bot: Option<gtk::Widget> = if net.saved {
                let key = format!("wifi:forget:{id}");
                let prompt = format!("Press again to forget {}", net.ssid);
                let fb = d.net_button(
                    &key,
                    "Forget",
                    Request::WifiForget {
                        ssid: net.ssid.clone(),
                    },
                    false,
                    Some((&key, &prompt)),
                );
                fb.add_css_class("flat-chip");
                fb.add_css_class("k-mini");
                Some(fb.upcast())
            } else {
                None
            };

            let row = kit::list_row(
                Some(sig.upcast_ref()),
                &net.ssid,
                &format!("{} dBm", net.rssi_dbm),
                badges,
                Some(&action_top),
                forget_bot.as_ref(),
                net.portal.then_some(Status::Burn),
                Some(&action_group),
            );
            content.append(&row);
        }
    }
    if selected.is_some() && !rendered_selected {
        d.clear_wifi_selected_quiet();
    }
}

/// Renders the `Map` tab: hybrid Pango+Cairo 3-column split-tunnel topology,
/// dynamic-badge ISP egress strip, peer-matched RTT card, and aligned route grid.
pub fn render_map(d: &Rc<Board>, content: &gtk::Box, s: &Snapshot, cfg: &Config) {
    let well = gtk::Box::new(gtk::Orientation::Vertical, 6);
    well.add_css_class("k-map-well");

    let cols = gtk::Box::new(gtk::Orientation::Horizontal, 16);
    let (left_wrap, left_col) = kit::flow_column("HOST");
    let (mid_wrap, mid_col) = kit::flow_column("INTERFACES");
    let (right_wrap, right_col) = kit::flow_column("DESTINATIONS");

    let mode = if s.network.resolver.mode.is_empty() {
        "resolver"
    } else {
        &s.network.resolver.mode
    };
    let host_node = kit::flow_node(
        "HOST",
        &format!(
            "{mode} \u{b7} {}L/{}R",
            s.network.links.len(),
            s.network.routes.len()
        ),
        Some(Status::Frost),
        false,
    );
    left_col.append(&host_node);

    // Prioritize default link and active tunnels so nothing important hides past 4.
    let mut links_sorted: Vec<&LinkView> = s.network.links.iter().collect();
    links_sorted.sort_by_key(|l| {
        if l.default_route {
            0u8
        } else if l.kind.is_tunnel() && l.carrier {
            1
        } else if l.carrier {
            2
        } else {
            3
        }
    });
    let shown: Vec<&LinkView> = links_sorted.iter().take(4).copied().collect();
    let hidden_count = links_sorted.len().saturating_sub(shown.len());

    let mut edges: Vec<FlowEdge> = vec![];
    let mut default_node: Option<gtk::Widget> = None;
    let mut tunnel_nodes: Vec<(&LinkView, gtk::Widget, Status)> = vec![];

    for link in &shown {
        let (tone, dashed) = if !link.carrier {
            (Status::Idle, true)
        } else if link.kind == LinkKind::Ethernet {
            (
                map_tone(view::ethernet_tone(
                    link,
                    s.network.lan.as_ref(),
                    s.network.online,
                )),
                false,
            )
        } else if link.kind == LinkKind::Wifi {
            (
                map_tone(view::wifi_tone(
                    &s.network.wifi,
                    s.network.lan.as_ref(),
                    link.default_route,
                )),
                false,
            )
        } else if link.kind.is_tunnel() {
            let prof = s.profiles.iter().find(|p| {
                p.session
                    .as_ref()
                    .is_some_and(|sess| sess.device == link.name)
            });
            let ttone = match prof {
                Some(p) if matches!(p.phase, Phase::Failed | Phase::Dropped | Phase::Stale) => {
                    Status::Stop
                }
                Some(p)
                    if p.health.degraded()
                        || matches!(
                            p.phase,
                            Phase::SignIn | Phase::Starting | Phase::Reconnecting
                        ) =>
                {
                    Status::Caution
                }
                _ => Status::Frost,
            };
            (ttone, false)
        } else if link.degraded_speed {
            (Status::Caution, false)
        } else {
            (Status::Go, false)
        };
        let detail = if !link.carrier {
            "standby".to_string()
        } else if link.kind.is_tunnel() || link.default_route {
            link.speed_label()
                .or_else(|| link.primary_addr().map(str::to_string))
                .unwrap_or_else(|| "up".into())
        } else {
            "no route".to_string()
        };
        let node = kit::flow_node(&link.name, &detail, Some(tone), dashed);
        let nw = node.clone().upcast::<gtk::Widget>();
        edges.push(FlowEdge {
            from: host_node.clone().upcast(),
            to: nw.clone(),
            from_y_frac: 0.5,
            tone: Some(tone),
            dashed,
            arrow: false,
        });
        if link.default_route && link.carrier {
            default_node = Some(nw.clone());
        } else if link.kind.is_tunnel() && link.carrier {
            tunnel_nodes.push((link, nw.clone(), tone));
        }
        mid_col.append(&node);
    }
    if hidden_count > 0 {
        let more = kit::flow_node(
            &format!("+{hidden_count} more"),
            "collapsed",
            Some(Status::Idle),
            true,
        );
        mid_col.append(&more);
    }

    // Separate destinations: LAN, ISP Egress, and one card per active tunnel (zero overlap).
    if let Some(def_w) = &default_node {
        let (lan_tone, lan_sub) = match s.network.lan.as_ref() {
            Some(l) if l.portal.is_captive() => (Status::Burn, "sign in req".to_string()),
            Some(l)
                if l.failed() > 0
                    || l.dns_ok == Some(false)
                    || matches!(l.portal, PortalState::Suspected) =>
            {
                (Status::Caution, "degraded".to_string())
            }
            _ => (
                Status::Go,
                s.network
                    .default_gateway
                    .as_deref()
                    .map(|g| format!("gw {g}"))
                    .unwrap_or_else(|| "local subnet".into()),
            ),
        };
        let lan_node = kit::flow_node("LAN", &lan_sub, Some(lan_tone), false);
        edges.push(FlowEdge {
            from: def_w.clone(),
            to: lan_node.clone().upcast(),
            from_y_frac: 0.35,
            tone: Some(lan_tone),
            dashed: false,
            arrow: true,
        });
        right_col.append(&lan_node);

        let outside_n: usize = cfg.profiles.iter().map(|p| p.outside.len()).sum();
        let captive = s.network.is_captive();
        let isp_tone = if captive { Some(Status::Burn) } else { None };
        let isp_sub = if captive {
            "portal blocked".into()
        } else if outside_n > 0 {
            format!("0.0/0 \u{b7} {outside_n} out")
        } else {
            "0.0/0 non-VPN".into()
        };
        let isp_node = kit::flow_node("ISP EGRESS", &isp_sub, isp_tone, false);
        edges.push(FlowEdge {
            from: def_w.clone(),
            to: isp_node.clone().upcast(),
            from_y_frac: 0.65,
            tone: isp_tone,
            dashed: false,
            arrow: true,
        });
        right_col.append(&isp_node);
    }

    for (link, tw, ttone) in tunnel_nodes {
        let prof = s.profiles.iter().find(|p| {
            p.session
                .as_ref()
                .is_some_and(|sess| sess.device == link.name)
        });
        let title = prof
            .map(|p| format!("VPN {}", p.name))
            .unwrap_or_else(|| format!("VPN {}", link.name));
        let zones = if ttone == Status::Stop {
            "failing".into()
        } else if ttone == Status::Caution {
            "degraded".into()
        } else {
            prof.and_then(|p| cfg.profile(&p.name))
                .filter(|p| !p.zones.is_empty())
                .map(|p| p.zones.join(", "))
                .or_else(|| {
                    s.network
                        .resolver
                        .links
                        .iter()
                        .find(|rl| rl.device == link.name && !rl.domains.is_empty())
                        .map(|rl| rl.domains.join(" "))
                })
                .unwrap_or_else(|| "split tunnel".into())
        };
        let vpn_node = kit::flow_node(&title, &zones, Some(ttone), false);
        edges.push(FlowEdge {
            from: tw,
            to: vpn_node.clone().upcast(),
            from_y_frac: 0.5,
            tone: Some(ttone),
            dashed: false,
            arrow: true,
        });
        right_col.append(&vpn_node);
    }
    if right_col.first_child().is_none() {
        right_col.append(&kit::flow_node(
            "OFFLINE",
            "no active route",
            Some(Status::Stop),
            true,
        ));
    }

    cols.append(&left_wrap);
    cols.append(&mid_wrap);
    cols.append(&right_wrap);
    let (
        mut has_go,
        mut has_frost,
        mut has_plain,
        mut has_caution,
        mut has_burn,
        mut has_stop,
        mut has_dashed,
    ) = (false, false, false, false, false, false, false);
    for e in &edges {
        if e.dashed {
            has_dashed = true;
        } else {
            match e.tone {
                Some(Status::Go) => has_go = true,
                Some(Status::Frost) => has_frost = true,
                None => has_plain = true,
                Some(Status::Caution) => has_caution = true,
                Some(Status::Burn) => has_burn = true,
                Some(Status::Stop) => has_stop = true,
                _ => {}
            }
        }
    }
    let mut legend_items: Vec<(&str, Option<Status>, bool)> = vec![];
    if has_go {
        legend_items.push(("Link ok", Some(Status::Go), false));
    }
    if has_frost {
        legend_items.push(("VPN ok", Some(Status::Frost), false));
    }
    if has_plain {
        legend_items.push(("ISP egress", None, false));
    }
    if has_caution {
        legend_items.push(("Degraded", Some(Status::Caution), false));
    }
    if has_burn {
        legend_items.push(("Portal", Some(Status::Burn), false));
    }
    if has_stop {
        legend_items.push(("Failing", Some(Status::Stop), false));
    }
    if has_dashed {
        legend_items.push(("Standby", Some(Status::Idle), true));
    }
    well.append(&kit::flow_canvas(&cols, edges));
    if !legend_items.is_empty() {
        well.append(&kit::legend_bar(&legend_items));
    }
    content.append(&well);

    // Public egress card with dynamic state badge.
    let revealed = d.egress_ip();
    let pending = d.egress_pending();
    let (eb_txt, eb_tone) = if revealed.is_some() {
        ("REVEALED", Status::Caution)
    } else if pending {
        ("LOADING", Status::Frost)
    } else {
        ("REDACTED", Status::Idle)
    };
    let egress = kit::card(
        Some(eb_tone),
        if revealed.is_some() {
            Emphasis::Outline
        } else {
            Emphasis::Quiet
        },
    );
    let eb = kit::badge(eb_txt, Some(eb_tone));
    egress.append(&kit::heading(
        "PUBLIC EGRESS (NON-VPN)",
        Some(eb.upcast_ref()),
        None,
    ));
    let erow = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let ip_text = revealed
        .clone()
        .or_else(|| pending.then(|| "Fetching egress IP...".into()))
        .unwrap_or_else(|| "Hidden until revealed".into());
    let lbl = kit::label(&ip_text, &["mono", "bright"]);
    lbl.set_hexpand(true);
    erow.append(&lbl);
    if s.network.egress_configured {
        let btn = gtk::Button::with_label(if revealed.is_some() || pending {
            "Hide"
        } else {
            "Reveal"
        });
        btn.set_widget_name("map:egress");
        btn.set_focus_on_click(false);
        btn.set_sensitive(d.is_online());
        btn.add_css_class("flat-chip");
        let bd = d.clone();
        d.register_drawn("map:egress");
        btn.connect_clicked(move |_| {
            if bd.settled("map:egress") {
                bd.toggle_egress_reveal();
            }
        });
        erow.append(&btn);
    } else {
        erow.append(&kit::label(
            "set network.egress_url",
            &["dim", "mono", "k-sub"],
        ));
    }
    egress.append(&erow);
    for p in &cfg.profiles {
        for o in &p.outside {
            egress.append(&kit::wrapped(
                &format!("Outside {}: {} ({})", p.name, o.host, o.note),
                &["k-caution", "reason", "mono"],
            ));
        }
    }
    content.append(&egress);

    // Configured LAN peers matched against IP or hostname probes.
    if !cfg.network.peers.is_empty() {
        let pc = kit::card(None, Emphasis::Quiet);
        let pb = kit::badge(
            &format!("{} peers", cfg.network.peers.len()),
            Some(Status::Idle),
        );
        pc.append(&kit::heading("LAN PEERS", Some(pb.upcast_ref()), None));
        for peer in &cfg.network.peers {
            let matched = view::probe_for_peer(peer, s.network.lan.as_ref());
            let (mark, right, rt_tone) = match matched {
                Some(pr) if pr.ok => (Mark::Ok, format!("{} ms", pr.ms), Some(Status::Go)),
                Some(pr) if peer.optional || pr.optional => {
                    (Mark::Note, "offline".into(), Some(Status::Idle))
                }
                Some(_) => (Mark::Fail, "down".into(), Some(Status::Stop)),
                None => (Mark::Note, "unchecked".into(), None),
            };
            let text = if peer.note.is_empty() {
                format!("{} ({})", peer.name, peer.host)
            } else {
                format!("{} \u{b7} {} ({})", peer.name, peer.host, peer.note)
            };
            pc.append(&kit::mark_row(mark, &text, &right, rt_tone));
        }
        content.append(&pc);
    }

    // Aligned Resolver & Routes grid (no space-padded strings).
    let rc = kit::card(None, Emphasis::Quiet);
    let rmode = if s.network.resolver.mode.is_empty() {
        "UNKNOWN".to_string()
    } else {
        s.network.resolver.mode.to_uppercase()
    };
    let rb = kit::badge(&rmode, Some(Status::Frost));
    rc.append(&kit::heading(
        "RESOLVER & ROUTES",
        Some(rb.upcast_ref()),
        None,
    ));
    let mut rows: Vec<Vec<gtk::Widget>> = vec![];
    for rl in &s.network.resolver.links {
        let scope = if rl.domains.is_empty() {
            if rl.default_route {
                "default DNS".into()
            } else {
                "link DNS".into()
            }
        } else {
            rl.domains.join(" ")
        };
        let via = if rl.servers.is_empty() {
            "-".into()
        } else {
            rl.servers.join(", ")
        };
        let c0 = kit::ellipsized(
            &scope,
            &["k-table-cell", "bright", "mono"],
            gtk::pango::EllipsizeMode::End,
        );
        c0.set_hexpand(true);
        let c1 = kit::ellipsized(
            &rl.device,
            &["k-table-cell", "k-frost", "mono"],
            gtk::pango::EllipsizeMode::End,
        );
        let c2 = kit::ellipsized(
            &via,
            &["k-table-cell", "dim", "mono"],
            gtk::pango::EllipsizeMode::End,
        );
        c2.set_hexpand(true);
        rows.push(vec![c0.upcast(), c1.upcast(), c2.upcast()]);
    }
    for rt in s.network.routes.iter().take(10) {
        let c0 = kit::ellipsized(
            &rt.dst,
            &["k-table-cell", "mono"],
            gtk::pango::EllipsizeMode::End,
        );
        c0.set_hexpand(true);
        let c1 = kit::ellipsized(
            &rt.device,
            &["k-table-cell", "dim", "mono"],
            gtk::pango::EllipsizeMode::End,
        );
        let via = rt
            .gateway
            .as_deref()
            .map(|g| format!("via {g} (m{})", rt.metric))
            .unwrap_or_else(|| format!("link (m{})", rt.metric));
        let c2 = kit::ellipsized(
            &via,
            &["k-table-cell", "dim", "mono"],
            gtk::pango::EllipsizeMode::End,
        );
        c2.set_hexpand(true);
        rows.push(vec![c0.upcast(), c1.upcast(), c2.upcast()]);
    }
    if rows.is_empty() {
        rc.append(&kit::label(
            "No routes or link resolvers recorded.",
            &["dim", "mono"],
        ));
    } else {
        rc.append(&kit::table_grid(
            &["SCOPE / DST", "IFACE", "VIA / DNS"],
            rows,
        ));
    }
    content.append(&rc);
}

fn split_error(err: Option<&str>, long_right: &str, empty_right: &str) -> (String, Option<String>) {
    let Some(e) = err.map(str::trim).filter(|s| !s.is_empty()) else {
        return (empty_right.to_string(), None);
    };
    if e.chars().count() > 16 {
        (long_right.to_string(), Some(e.to_string()))
    } else {
        (e.to_string(), None)
    }
}

type CheckRowItem = (Mark, String, String, Option<Status>, Option<String>);

/// Renders a top-priority failure/trouble summary card when anything fails on `Checks`.
pub fn checks_trouble_card(s: &Snapshot, cfg: &Config) -> Option<gtk::Box> {
    let mut rows: Vec<CheckRowItem> = vec![];
    if let Some(lan) = &s.network.lan {
        match &lan.portal {
            PortalState::Captive { portal_host } => rows.push((
                Mark::Fail,
                format!("Captive portal ({portal_host})"),
                "sign in".into(),
                Some(Status::Burn),
                None,
            )),
            PortalState::Suspected => rows.push((
                Mark::Warn,
                "Portal check returned unexpected response".into(),
                "check".into(),
                Some(Status::Caution),
                None,
            )),
            PortalState::Clear => {}
        }
        if lan.dns_ok == Some(false) {
            rows.push((
                Mark::Fail,
                "Gateway DNS port 53 unreachable".into(),
                "fail".into(),
                Some(Status::Stop),
                None,
            ));
        }
        for pr in lan.probes.iter().filter(|p| !p.ok && !p.optional) {
            let name = view::probe_display_name(&pr.target, &cfg.network.peers);
            let (right, detail) = split_error(pr.error.as_deref(), "failed", "no answer");
            rows.push((
                Mark::Fail,
                format!("LAN {name}"),
                right,
                Some(Status::Stop),
                detail,
            ));
        }
    }
    for p in s.profiles.iter().filter(|p| p.phase != Phase::Off) {
        if let Some(ch) = &p.checks {
            if let Some(d) = &ch.no_device {
                rows.push((
                    Mark::Fail,
                    format!("{}: missing interface {d}", p.name),
                    "fail".into(),
                    Some(Status::Stop),
                    None,
                ));
            }
            for pr in &ch.probes {
                if pr.bypasses(&ch.device) {
                    rows.push((
                        Mark::Warn,
                        format!("{}: {} bypassed {}", p.name, pr.target, ch.device),
                        pr.via.clone().unwrap_or_else(|| "other".into()),
                        Some(Status::Caution),
                        None,
                    ));
                } else if !pr.ok {
                    let (right, detail) = split_error(pr.error.as_deref(), "failed", "no answer");
                    rows.push((
                        Mark::Fail,
                        format!("{}: {}", p.name, pr.target),
                        right,
                        Some(Status::Stop),
                        detail,
                    ));
                }
            }
            for m in &ch.dns_missing {
                rows.push((
                    Mark::Warn,
                    format!("{}: missing {m}", p.name),
                    "DNS".into(),
                    Some(Status::Caution),
                    None,
                ));
            }
            if let Some(e) = &ch.dns_error {
                let (right, detail) = split_error(Some(e), "error", "error");
                rows.push((
                    Mark::Fail,
                    format!("{}: DNS error", p.name),
                    right,
                    Some(Status::Stop),
                    detail,
                ));
            }
        }
    }
    if rows.is_empty() {
        return None;
    }
    let c = kit::card(Some(Status::Stop), Emphasis::Tint);
    let badge = kit::badge(&format!("{} FAILING", rows.len()), Some(Status::Stop));
    c.append(&kit::heading(
        "NEEDS ATTENTION",
        Some(badge.upcast_ref()),
        Some(Status::Stop),
    ));
    for (m, text, right, rt, detail) in rows {
        c.append(&kit::mark_row_detail(
            m,
            &text,
            &right,
            rt,
            detail.as_deref(),
        ));
    }
    Some(c)
}

/// Unified Live Probe Matrix card using `kit::mark_row_detail` across VPN, LAN, and portal checks.
pub fn checks_probe_matrix(s: &Snapshot, cfg: &Config) -> Option<gtk::Box> {
    let mut total = 0usize;
    let mut ok_count = 0usize;
    let mut opt_offline = 0usize;
    let mut sections: Vec<(&str, Vec<CheckRowItem>)> = vec![];

    let mut vpn_rows = vec![];
    for p in s.profiles.iter().filter(|p| p.phase != Phase::Off) {
        if let Some(ch) = &p.checks {
            for pr in &ch.probes {
                total += 1;
                let bypass = pr.bypasses(&ch.device);
                if pr.ok && !bypass {
                    ok_count += 1;
                }
                let mark = if bypass {
                    Mark::Warn
                } else if pr.ok {
                    Mark::Ok
                } else {
                    Mark::Fail
                };
                let (right, detail) = if bypass {
                    (
                        format!("via {}", pr.via.as_deref().unwrap_or("other")),
                        None,
                    )
                } else if pr.ok {
                    (format!("{} ms \u{b7} {}", pr.ms, ch.device), None)
                } else {
                    split_error(pr.error.as_deref(), "failed", "no answer")
                };
                let rt = if bypass {
                    Some(Status::Caution)
                } else if pr.ok {
                    Some(Status::Go)
                } else {
                    Some(Status::Stop)
                };
                vpn_rows.push((mark, pr.target.clone(), right, rt, detail));
            }
        }
    }
    if !vpn_rows.is_empty() {
        sections.push(("VPN", vpn_rows));
    }

    if let Some(lan) = &s.network.lan {
        let mut lan_rows = vec![];
        for pr in &lan.probes {
            let name = view::probe_display_name(&pr.target, &cfg.network.peers);
            let label = if name != view::probe_host(&pr.target) {
                format!("{name} ({})", view::probe_host(&pr.target))
            } else {
                pr.target.clone()
            };
            if pr.ok {
                total += 1;
                ok_count += 1;
                lan_rows.push((
                    Mark::Ok,
                    label,
                    format!("{} ms", pr.ms),
                    Some(Status::Go),
                    None,
                ));
            } else if pr.optional {
                opt_offline += 1;
                lan_rows.push((
                    Mark::Note,
                    label,
                    "offline".into(),
                    Some(Status::Idle),
                    None,
                ));
            } else {
                total += 1;
                let (right, detail) = split_error(pr.error.as_deref(), "failed", "no answer");
                lan_rows.push((Mark::Fail, label, right, Some(Status::Stop), detail));
            }
        }
        if !lan_rows.is_empty() {
            sections.push(("LAN & HOMELAB", lan_rows));
        }

        let mut net_rows = vec![];
        if let Some(ms) = lan.portal_ms {
            total += 1;
            let clear = matches!(lan.portal, PortalState::Clear);
            if clear {
                ok_count += 1;
            }
            let (mark, txt, right, rt) = match &lan.portal {
                PortalState::Clear => (
                    Mark::Ok,
                    "Captive portal check".into(),
                    format!("{ms} ms"),
                    Some(Status::Go),
                ),
                PortalState::Suspected => (
                    Mark::Warn,
                    "Portal check unexpected".into(),
                    format!("{ms} ms"),
                    Some(Status::Caution),
                ),
                PortalState::Captive { portal_host } => (
                    Mark::Fail,
                    format!("Portal ({portal_host})"),
                    "intercepted".into(),
                    Some(Status::Burn),
                ),
            };
            net_rows.push((mark, txt, right, rt, None));
        }
        if let (Some(ok), Some(ms)) = (lan.dns_ok, lan.dns_ms) {
            total += 1;
            if ok {
                ok_count += 1;
            }
            net_rows.push((
                if ok { Mark::Ok } else { Mark::Fail },
                "Gateway DNS port 53".into(),
                if ok {
                    format!("{ms} ms")
                } else {
                    "unreachable".into()
                },
                Some(if ok { Status::Go } else { Status::Stop }),
                None,
            ));
        }
        if !net_rows.is_empty() {
            sections.push(("INTERNET & PORTAL", net_rows));
        }
    }

    if total == 0 && opt_offline == 0 {
        return None;
    }
    let (btone, badge_txt) = if total == 0 {
        (Status::Idle, format!("{opt_offline} OFFLINE"))
    } else {
        let all_ok = ok_count == total;
        (
            if all_ok { Status::Go } else { Status::Caution },
            format!("{ok_count}/{total} OK"),
        )
    };
    let c = kit::card(Some(btone), Emphasis::Quiet);
    let badge = kit::badge(&badge_txt, Some(btone));
    c.append(&kit::heading(
        "PROBE MATRIX",
        Some(badge.upcast_ref()),
        None,
    ));
    for (title, rows) in sections {
        c.append(&kit::section_kicker(title));
        for (m, text, right, rt, detail) in rows {
            c.append(&kit::mark_row_detail(
                m,
                &text,
                &right,
                rt,
                detail.as_deref(),
            ));
        }
    }
    Some(c)
}

/// Structured PHY link counters card (`kit::kv` rows so nothing truncates).
/// The counts are clocks: they move without a rebuild.
pub fn checks_counters_card(d: &Rc<Board>, s: &Snapshot) -> Option<gtk::Box> {
    fn traffic(c: &LinkCounters) -> String {
        format!(
            "{} / {}",
            bytes(c.rx_bytes as f64),
            bytes(c.tx_bytes as f64)
        )
    }
    fn errors(c: &LinkCounters) -> String {
        format!("{} / {}", c.rx_errors, c.tx_errors)
    }
    fn dropped(c: &LinkCounters) -> String {
        format!("{} ({}/min)", c.rx_dropped, c.rx_dropped_per_min)
    }
    let phys: Vec<_> = s
        .network
        .links
        .iter()
        .filter(|l| l.kind.is_physical() || l.kind.is_tunnel())
        .collect();
    if phys.is_empty() {
        return None;
    }
    let c = kit::card(None, Emphasis::Quiet);
    let badge = kit::badge("KERNEL", Some(Status::Idle));
    c.append(&kit::heading(
        "PHY & LINK COUNTERS",
        Some(badge.upcast_ref()),
        None,
    ));
    for l in phys {
        c.append(&kit::section_kicker(&l.name.to_uppercase()));
        let spd = match (l.speed_label(), l.max_speed_mbps) {
            (Some(cur), Some(max)) => format!("{cur} (max {max})"),
            (Some(cur), None) => cur,
            _ => l.oper.as_str().into(),
        };
        let err_total = l.counters.rx_errors + l.counters.tx_errors;
        let rows = [
            (
                "Link / MTU",
                format!("{spd} \u{b7} mtu {}", l.mtu),
                l.degraded_speed.then_some(Status::Caution),
            ),
            ("RX / TX", traffic(&l.counters), None),
            (
                "Errors (rx/tx)",
                errors(&l.counters),
                (err_total > 0).then_some(Status::Stop),
            ),
            (
                "RX dropped",
                dropped(&l.counters),
                (l.counters.rx_dropped_per_min > 0).then_some(Status::Caution),
            ),
        ];
        let grid = kit::kv(&rows);
        for (row, text) in [
            (1, traffic as fn(&LinkCounters) -> String),
            (2, errors),
            (3, dropped),
        ] {
            if let Some(v) = grid
                .child_at(1, row)
                .and_then(|w| w.downcast::<gtk::Label>().ok())
            {
                let link = l.name.clone();
                d.keep_current(&v, move |s| {
                    let l = s.network.links.iter().find(|l| l.name == link)?;
                    Some(text(&l.counters))
                });
            }
        }
        c.append(&grid);
    }
    Some(c)
}

/// Structured `systemd-resolved` summary card (`kit::kv`).
pub fn checks_resolved_card(s: &Snapshot) -> gtk::Box {
    let r = &s.network.resolver;
    let c = kit::card(None, Emphasis::Quiet);
    let mode_lbl = if r.mode.is_empty() {
        "unknown"
    } else {
        &r.mode
    };
    let badge = kit::badge(&mode_lbl.to_uppercase(), Some(Status::Frost));
    c.append(&kit::heading(
        "SYSTEMD-RESOLVED",
        Some(badge.upcast_ref()),
        None,
    ));
    let mut rows: Vec<(&str, String, Option<Status>)> = vec![(
        "LLMNR / mDNS",
        format!(
            "{} / {}",
            r.llmnr_global.as_deref().unwrap_or("-"),
            r.mdns_global.as_deref().unwrap_or("-")
        ),
        None,
    )];
    if !r.fallback_servers.is_empty() {
        rows.push(("Fallback", r.fallback_servers.join(", "), None));
    }
    for rl in &r.links {
        let srv = if rl.servers.is_empty() {
            "-".into()
        } else {
            rl.servers.join(", ")
        };
        let dom = if rl.domains.is_empty() {
            if rl.default_route {
                " (+DR)".into()
            } else {
                String::new()
            }
        } else {
            format!(" ({})", rl.domains.join(" "))
        };
        rows.push((
            rl.device.as_str(),
            format!("{srv}{dom}"),
            (!rl.default_route && !rl.domains.is_empty()).then_some(Status::Frost),
        ));
    }
    c.append(&kit::kv(&rows));
    c
}

/// Interactive `tablet why <host>` trace card rendered at the bottom of `Checks`.
pub fn checks_why_card(d: &Rc<Board>) -> gtk::Box {
    let c = kit::card(None, Emphasis::Quiet);
    let badge = kit::badge("6-STAGE", Some(Status::Frost));
    c.append(&kit::heading(
        "TRACE HOST (WHY)",
        Some(badge.upcast_ref()),
        None,
    ));

    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let entry = gtk::Entry::new();
    entry.set_widget_name("checks:why:input");
    entry.set_placeholder_text(Some("host or peer (e.g. api.corp.example.com)"));
    entry.set_hexpand(true);
    entry.set_text(&d.why_host());
    {
        // Checks may be rebuilt before it is run.
        let bd = Rc::downgrade(d);
        entry.connect_changed(move |e| {
            if let Some(d) = bd.upgrade() {
                d.set_why_host(e.text().to_string());
            }
        });
    }
    let run_btn = gtk::Button::with_label("Trace");
    run_btn.set_widget_name("checks:why:run");
    run_btn.set_focus_on_click(false);
    run_btn.set_sensitive(d.is_online());
    run_btn.add_css_class("flat-chip");

    let run_trace: Rc<dyn Fn()> = {
        let bd = d.clone();
        let ew = entry.downgrade();
        Rc::new(move || {
            if !bd.is_online() {
                return;
            }
            let Some(e) = ew.upgrade() else { return };
            let target = e.text().trim().to_string();
            if target.is_empty() {
                return;
            }
            bd.run_why(target);
        })
    };
    {
        let rt = run_trace.clone();
        entry.connect_activate(move |_| rt());
    }
    {
        let rt = run_trace;
        run_btn.connect_clicked(move |_| rt());
    }
    bar.append(&entry);
    bar.append(&run_btn);
    c.append(&bar);

    let result_box = gtk::Box::new(gtk::Orientation::Vertical, 4);
    populate_why_result(
        &result_box,
        d.why_trace().as_ref(),
        d.why_at(),
        d.why_error().as_deref(),
        d.why_pending(),
    );
    c.append(&result_box);
    d.set_why_widgets(entry, result_box);
    c
}

/// Re-renders the `tablet why` output box in place without rebuilding `Checks`.
pub fn populate_why_result(
    box_: &gtk::Box,
    trace: Option<&TraceReport>,
    at: Option<f64>,
    err: Option<&str>,
    pending: bool,
) {
    bar_anchor::widgets::clear(box_);
    if pending {
        box_.append(&kit::label(
            "Tracing route, DNS, and probe...",
            &["dim", "mono"],
        ));
        return;
    }
    if let Some(e) = err {
        box_.append(&kit::wrapped(e, &["k-stop", "reason", "mono"]));
        return;
    }
    let Some(r) = trace else {
        box_.append(&kit::label(
            "Enter a host or peer to trace DNS, route, link, and reachability.",
            &["dim", "k-sub"],
        ));
        return;
    };
    let well = gtk::Box::new(gtk::Orientation::Vertical, 4);
    well.add_css_class("k-well-strip");
    let hdr = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let cmd = kit::ellipsized(
        &format!("$ tablet why {}", r.target),
        &["bright", "mono"],
        gtk::pango::EllipsizeMode::End,
    );
    cmd.set_hexpand(true);
    let exit_tone = match r.exit_code {
        0 => Status::Go,
        75 => Status::Caution,
        _ => Status::Stop,
    };
    hdr.append(&cmd);
    hdr.append(&kit::badge(
        &format!("exit {}", r.exit_code),
        Some(exit_tone),
    ));
    well.append(&hdr);
    let summary = match at {
        Some(ts) => format!("{} (traced {})", r.summary, hhmm(ts)),
        None => r.summary.clone(),
    };
    well.append(&kit::wrapped(&summary, &["reason"]));
    for st in &r.stages {
        if st.ok == Some(false) && st.detail.chars().count() > 26 {
            well.append(&kit::mark_row_detail(
                Mark::Fail,
                &st.stage,
                "failed",
                Some(Status::Stop),
                Some(&st.detail),
            ));
        } else {
            let m = match st.ok {
                Some(true) => Mark::Ok,
                Some(false) => Mark::Fail,
                None => Mark::Note,
            };
            well.append(&kit::mark_row(m, &st.detail, &st.stage, None));
        }
    }
    box_.append(&well);
}

/// Additional Doctor card covering network backend, resolver flags, and legacy udev hook.
pub fn doctor_network_card(s: &Snapshot, cfg: &Config) -> gtk::Box {
    let c = kit::card(None, Emphasis::Quiet);
    let bk = if s.network.backend.is_empty() {
        "UNKNOWN".to_string()
    } else {
        s.network.backend.to_uppercase()
    };
    let badge = kit::badge(&bk, Some(Status::Frost));
    c.append(&kit::heading(
        "NETWORK STACK",
        Some(badge.upcast_ref()),
        None,
    ));
    let resolver = if s.network.resolver.mode.is_empty() {
        "unknown"
    } else {
        &s.network.resolver.mode
    };
    let wifi_bk = if s.network.wifi.backend.is_empty() {
        "none"
    } else {
        &s.network.wifi.backend
    };
    let rows = [
        ("Resolver", resolver.to_string(), None),
        (
            "LLMNR",
            s.network
                .resolver
                .llmnr_global
                .clone()
                .unwrap_or_else(|| "-".into()),
            None,
        ),
        (
            "mDNS",
            s.network
                .resolver
                .mdns_global
                .clone()
                .unwrap_or_else(|| "-".into()),
            None,
        ),
        ("Wi-Fi backend", wifi_bk.to_string(), None),
        (
            "Egress check",
            if s.network.egress_configured {
                "configured".into()
            } else {
                "not set".into()
            },
            s.network.egress_configured.then_some(Status::Go),
        ),
        (
            "Udev DNS hook",
            if s.network.udev_dns_hook {
                "legacy present".into()
            } else {
                "absent".into()
            },
            s.network.udev_dns_hook.then_some(Status::Caution),
        ),
    ];
    c.append(&kit::kv(&rows));
    if s.network.udev_dns_hook && cfg.profiles.iter().any(|p| p.apply_dns) {
        c.append(&kit::wrapped(
            "Legacy 80-openvpn3-tun-dns.rules udev hook is still present; safe to remove after verifying native apply_dns on reconnect.",
            &["k-caution", "reason"],
        ));
    }
    c
}
