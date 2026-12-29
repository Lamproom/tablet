//! Unified network drawer views for `tablet-board`: captive portal banner,
//! Ethernet/Wi-Fi link cards, interactive Wi-Fi picker (with inline
//! `PasswordEntry` cleared immediately on submit), live Cairo split-tunnel
//! route/DNS topology map colored from `bar_anchor::look::Ink`, and LAN/PHY
//! diagnostic sections.

use crate::drawer::{Board, Msg};
use bar_anchor::widgets;
use gtk::prelude::*;
use std::rc::Rc;
use tablet_core::config::Config;
use tablet_core::model::Snapshot;
use tablet_core::network::{LinkKind, PortalState, WifiNetwork, WifiSecurity, rssi_to_pct};
use tablet_core::protocol::{Request, SecretString};
use tablet_core::text::bytes;

fn card(classes: &[&str]) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.add_css_class("card");
    for c in classes {
        b.add_css_class(c);
    }
    b
}

fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = widgets::label(text, classes);
    if !classes.contains(&"t-label") {
        l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    }
    l
}

fn wrapped(text: &str, classes: &[&str]) -> gtk::Label {
    widgets::wrapped(text, classes, None)
}

fn heading(left: &str, right: &str, phase_cls: Option<&str>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.add_css_class("heading");
    let mut left_cls = vec!["t-label"];
    if let Some(c) = phase_cls {
        left_cls.push("phase");
        left_cls.push(c);
    }
    let l = label(left, &left_cls);
    l.set_hexpand(true);
    row.append(&l);
    if !right.is_empty() {
        let mut r_cls = vec!["t-label"];
        if let Some(c) = phase_cls {
            r_cls.push("phase");
            r_cls.push(c);
        }
        row.append(&label(right, &r_cls));
    }
    row
}

fn send_async(tx: &async_channel::Sender<Msg>, req: Request) {
    let tx = tx.clone();
    std::thread::spawn(move || {
        let msg = match tablet_core::protocol::request(&req) {
            Ok(r) => match r.error {
                Some(e) => Msg::Error(e),
                None => match r.message {
                    Some(m) => Msg::Said(m),
                    None => return,
                },
            },
            Err(e) => Msg::Error(format!("{e:#}")),
        };
        let _ = tx.send_blocking(msg);
    });
}

fn send_btn(
    tx: &async_channel::Sender<Msg>,
    name: &str,
    text: &str,
    req: Request,
    primary: bool,
) -> gtk::Button {
    let b = gtk::Button::with_label(text);
    b.set_widget_name(name);
    b.set_focus_on_click(false);
    if primary {
        b.add_css_class("primary");
    }
    let tx = tx.clone();
    b.connect_clicked(move |_| send_async(&tx, req.clone()));
    b
}

/// Captive portal card shown at the top of `Now` when a portal intercepts traffic.
pub fn portal_card(d: &Rc<Board>, s: &Snapshot) -> Option<gtk::Box> {
    let lan = s.network.lan.as_ref()?;
    let PortalState::Captive { portal_host } = &lan.portal else {
        return None;
    };
    let c = card(&["burn"]);
    c.append(&heading("CAPTIVE PORTAL", "SIGN IN REQUIRED", Some("burn")));
    c.append(&wrapped(
        &format!("Network check was redirected to {portal_host}."),
        &["reason"],
    ));
    let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    btns.add_css_class("actions");
    if s.network.portal_page {
        btns.append(&send_btn(
            d.tx(),
            "net:portal:open",
            "Open portal sign-in",
            Request::OpenPortal,
            true,
        ));
    }
    btns.append(&send_btn(
        d.tx(),
        "net:portal:recheck",
        "Re-check",
        Request::CheckNetwork,
        false,
    ));
    c.append(&btns);
    Some(c)
}

/// Physical link cards + egress strip rendered beneath VPN cards on `Now`.
pub fn now_network_cards(d: &Rc<Board>, s: &Snapshot, cfg: &Config) -> Vec<gtk::Box> {
    let mut out = vec![];
    for link in s
        .network
        .links
        .iter()
        .filter(|l| l.kind == LinkKind::Ethernet)
    {
        let cls = if link.degraded_speed {
            "caution"
        } else if link.carrier {
            "go"
        } else {
            "idle-card"
        };
        let c = card(&[cls]);
        let badge_txt = if link.degraded_speed {
            format!(
                "{} / {} MAX",
                link.speed_label().unwrap_or_default(),
                link.max_speed_mbps.unwrap_or(0)
            )
        } else if link.carrier {
            let mut bits = vec!["UP".to_string()];
            if let Some(spd) = link.speed_label() {
                bits.push(spd);
            }
            if let Some(dup) = &link.duplex {
                bits.push(dup.to_uppercase());
            }
            bits.join(" \u{b7} ")
        } else {
            "NO CARRIER".into()
        };
        let title = match &link.driver {
            Some(drv) => format!("ETHERNET \u{b7} {}", drv.to_uppercase()),
            None => "ETHERNET".into(),
        };
        c.append(&heading(
            &title,
            &badge_txt,
            Some(if link.degraded_speed {
                "caution"
            } else if link.carrier {
                "go"
            } else {
                "idle"
            }),
        ));
        let top = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let name = label(&link.name, &["big"]);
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
            top.append(&label(&sub_bits.join(" \u{b7} "), &["dim", "mono"]));
        }
        c.append(&top);
        if let Some(lan) = &s.network.lan
            && !lan.probes.is_empty()
            && link.default_route
        {
            let mut peers = vec![];
            for pr in &lan.probes {
                let mark = if pr.ok { "\u{2713}" } else { "\u{2717}" };
                let ms = if pr.ok {
                    format!(" {}ms", pr.ms)
                } else {
                    String::new()
                };
                let short = pr.target.split(':').next().unwrap_or(&pr.target);
                peers.push(format!("{short}{ms} {mark}"));
            }
            let pl = wrapped(&peers.join("  "), &["dim", "mono"]);
            c.append(&pl);
        }
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        btns.add_css_class("actions");
        btns.append(&send_btn(
            d.tx(),
            "net:lan:check",
            "Check LAN",
            Request::CheckNetwork,
            false,
        ));
        if link.managed_by == "networkd" {
            btns.append(&send_btn(
                d.tx(),
                &format!("net:renew:{}", link.name),
                "Renew DHCP",
                Request::LinkRenew {
                    device: link.name.clone(),
                },
                false,
            ));
        }
        if let Some(metric) = link.metric {
            let meta = label(
                &format!("metric {metric} \u{b7} mtu {}", link.mtu),
                &["dim", "mono"],
            );
            meta.set_hexpand(true);
            meta.set_xalign(1.0);
            btns.append(&meta);
        }
        c.append(&btns);
        out.push(c);
    }

    // Compact Wi-Fi summary card on Now tab.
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
        let active = w.active_ssid.as_deref();
        let c = card(&[if active.is_some() { "go" } else { "idle-card" }]);
        let right = if w.rfkill_blocked {
            "RFKILL BLOCKED".to_string()
        } else if let Some(rssi) = w.active_rssi {
            format!("CONNECTED \u{b7} {} dBm", rssi)
        } else if w.powered {
            "RADIO ON \u{b7} IDLE".to_string()
        } else {
            "STANDBY \u{b7} RADIO OFF".to_string()
        };
        c.append(&heading(
            &format!("WI-FI \u{b7} {}", w.backend.to_uppercase()),
            &right,
            Some(if active.is_some() { "go" } else { "idle" }),
        ));
        let line = match active {
            Some(ssid) => format!(
                "{dev} \u{b7} {ssid}{}",
                w.active_band
                    .as_deref()
                    .map(|b| format!(" ({b})"))
                    .unwrap_or_default()
            ),
            None if w.backend == "none" => {
                format!("{dev} \u{b7} install iwd or NetworkManager for control")
            }
            None => format!(
                "{dev} \u{b7} rfkill {}",
                if w.rfkill_blocked {
                    "blocked"
                } else {
                    "unblocked"
                }
            ),
        };
        c.append(&label(&line, &["dim", "mono"]));
        if w.backend != "none" {
            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            btns.append(&send_btn(
                d.tx(),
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
            ));
            let open_wifi = gtk::Button::with_label("Open Wi-Fi");
            open_wifi.set_widget_name("wifi:open");
            open_wifi.set_focus_on_click(false);
            let bd = d.clone();
            open_wifi.connect_clicked(move |_| bd.open_wifi_tab());
            btns.append(&open_wifi);
            c.append(&btns);
        }
        out.push(c);
    }

    // Egress / split-tunnel note strip.
    if s.network.online {
        let strip = gtk::Box::new(gtk::Orientation::Vertical, 2);
        strip.add_css_class("egress-strip");
        let dev = s.network.default_device.as_deref().unwrap_or("link");
        let outside_count: usize = cfg.profiles.iter().map(|p| p.outside.len()).sum();
        let mut msg = format!("Default egress via {dev} (non-VPN)");
        if outside_count > 0 {
            msg.push_str(&format!(" \u{b7} {outside_count} outside rule(s)"));
        }
        if let Some(llmnr) = &s.network.resolver.llmnr_global {
            msg.push_str(&format!(" \u{b7} LLMNR={llmnr}"));
        }
        strip.append(&wrapped(&msg, &["mono"]));
        out.push(strip);
    }
    out
}

/// Renders the `Wi-Fi` tab with radio toggle, scan, filter, active card,
/// inline `PasswordEntry` passphrase prompt, and hidden network entry.
pub fn render_wifi(d: &Rc<Board>, content: &gtk::Box, s: &Snapshot) {
    let w = &s.network.wifi;
    if w.backend == "none" {
        let c = card(&["idle-card"]);
        c.append(&heading("WI-FI BACKEND", "UNAVAILABLE", Some("idle")));
        c.append(&wrapped(
            "No Wi-Fi control daemon is running. Install and start iwd (for systemd-networkd) or NetworkManager to scan and join networks from Tablet.",
            &["dim"],
        ));
        content.append(&c);
        return;
    }

    let ctrl = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    ctrl.add_css_class("actions");
    let dev_lbl = label(
        &format!("{} ({})", w.device.as_deref().unwrap_or("wlan"), w.backend),
        &["bright", "mono"],
    );
    dev_lbl.set_hexpand(true);
    ctrl.append(&dev_lbl);
    let radio_btn = gtk::Button::with_label(if w.powered { "Radio: ON" } else { "Radio: OFF" });
    radio_btn.set_widget_name("wifi:radio");
    radio_btn.set_focus_on_click(false);
    {
        let tx = d.tx().clone();
        let bd = d.clone();
        radio_btn.connect_clicked(move |_| {
            let powered = bd
                .current_snap()
                .map(|s| s.network.wifi.powered)
                .unwrap_or(false);
            send_async(&tx, Request::WifiPower { enabled: !powered });
        });
    }
    ctrl.append(&radio_btn);
    ctrl.append(&send_btn(
        d.tx(),
        "wifi:scan",
        "Scan",
        Request::WifiScan,
        false,
    ));
    let hidden_btn = gtk::Button::with_label("Hidden");
    hidden_btn.set_widget_name("wifi:hidden");
    hidden_btn.set_focus_on_click(false);
    {
        let bd = d.clone();
        hidden_btn.connect_clicked(move |_| bd.toggle_hidden_wifi());
    }
    ctrl.append(&hidden_btn);
    content.append(&ctrl);

    // Hidden network join form lives above the filter so filtering never tears it down.
    if d.wifi_hidden_open() {
        let hc = card(&["selected"]);
        hc.append(&heading("JOIN HIDDEN NETWORK", "HIDDEN", Some("frost")));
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
        join.set_focus_on_click(false);
        join.add_css_class("primary");
        let submit_hidden: Rc<dyn Fn()> = {
            let tx = d.tx().clone();
            let bd = d.clone();
            let s_in = ssid_in.downgrade();
            let sec_in = sec_dd.downgrade();
            let p_in = pw_in.downgrade();
            let a_chk = auto_chk.downgrade();
            Rc::new(move || {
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
                let raw_pw = p_in.text().to_string();
                p_in.set_text(""); // Wipe entry immediately.
                let passphrase = if security == "open" || raw_pw.is_empty() {
                    None
                } else {
                    Some(SecretString::new(raw_pw))
                };
                send_async(
                    &tx,
                    Request::WifiConnect {
                        ssid,
                        passphrase,
                        security: Some(security.into()),
                        hidden: true,
                        auto_connect: a_chk.is_active(),
                    },
                );
                bd.toggle_hidden_wifi();
            })
        };
        {
            let sh = submit_hidden.clone();
            join.connect_clicked(move |_| sh());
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
        cancel.set_focus_on_click(false);
        {
            let bd = d.clone();
            let s_in = ssid_in.downgrade();
            let p_in = pw_in.downgrade();
            cancel.connect_clicked(move |_| {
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
        if d.take_wifi_focus_form() {
            ssid_in.grab_focus();
        }
    }

    // Filter input updates the list box in place from the latest snapshot so typing never loses focus.
    let filter_entry = gtk::SearchEntry::new();
    filter_entry.set_placeholder_text(Some("Filter networks..."));
    filter_entry.set_text(&d.wifi_filter());
    let list_box = gtk::Box::new(gtk::Orientation::Vertical, 6);
    {
        let bd = d.clone();
        let lb = list_box.clone();
        filter_entry.connect_search_changed(move |e| {
            let q = e.text().to_string();
            // Skip GTK4's delayed search-changed after initial set_text.
            if q == bd.wifi_filter() {
                return;
            }
            bd.set_wifi_filter_raw(q);
            if let Some(snap) = bd.current_snap() {
                bar_anchor::widgets::clear(&lb);
                populate_wifi_list(&bd, &lb, &snap);
            }
        });
    }
    content.append(&filter_entry);
    // Append list_box before populating so grab_focus runs on rooted widgets.
    content.append(&list_box);
    populate_wifi_list(d, &list_box, s);
    // Clear any unused one-shot focus flag (e.g. saved/open network card).
    let _ = d.take_wifi_focus_form();
    d.set_wifi_widgets(list_box, radio_btn, filter_entry);
}

/// Refreshes the Wi-Fi radio label and network list without disturbing filter entry focus.
pub fn refresh_wifi_in_place(d: &Rc<Board>, s: &Snapshot) {
    if let Some(radio) = d.wifi_radio_widget() {
        radio.set_label(if s.network.wifi.powered {
            "Radio: ON"
        } else {
            "Radio: OFF"
        });
    }
    if let Some(lb) = d.wifi_list_widget() {
        bar_anchor::widgets::clear(&lb);
        populate_wifi_list(d, &lb, s);
    }
}

fn populate_wifi_list(d: &Rc<Board>, content: &gtk::Box, s: &Snapshot) {
    d.set_wifi_pw(None);
    let w = &s.network.wifi;

    let filter = d.wifi_filter().to_ascii_lowercase();
    let selected = d.wifi_selected();
    let mut rendered_selected = false;
    let visible: Vec<&WifiNetwork> = w
        .networks
        .iter()
        .filter(|n| filter.is_empty() || n.ssid.to_ascii_lowercase().contains(&filter))
        .collect();
    if visible.is_empty() {
        if selected.is_some() {
            d.clear_wifi_selected_quiet();
        }
        let c = card(&[]);
        c.append(&wrapped(
            if w.powered {
                "No networks found yet. Click Scan to search."
            } else {
                "Wi-Fi radio is off."
            },
            &["dim"],
        ));
        content.append(&c);
        return;
    }

    for net in visible {
        let is_sel = selected.as_deref() == Some(net.ssid.as_str());
        if net.connected {
            let c = card(&["go"]);
            let pct = rssi_to_pct(net.rssi_dbm);
            c.append(&heading(
                &format!("{} \u{b7} CONNECTED", net.ssid),
                &format!("{} dBm ({pct}%)", net.rssi_dbm),
                Some("go"),
            ));
            let mut tags = vec![net.security.label().to_string()];
            if !net.band.is_empty() {
                tags.push(net.band.clone());
            }
            if let Some(rate) = w.active_rate_mbps {
                tags.push(format!("{rate} Mb/s"));
            }
            if net.auto_connect {
                tags.push("auto".into());
            }
            c.append(&label(&tags.join(" \u{b7} "), &["dim", "mono"]));
            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            btns.append(&send_btn(
                d.tx(),
                "wifi:disc",
                "Disconnect",
                Request::WifiDisconnect,
                false,
            ));
            if net.saved {
                btns.append(&send_btn(
                    d.tx(),
                    &format!("wifi:forget:{}", net.ssid),
                    "Forget",
                    Request::WifiForget {
                        ssid: net.ssid.clone(),
                    },
                    false,
                ));
            }
            c.append(&btns);
            content.append(&c);
        } else if is_sel {
            rendered_selected = true;
            let c = card(&["caution"]);
            c.append(&heading(
                &net.ssid,
                &format!("{} dBm", net.rssi_dbm),
                Some("frost"),
            ));
            let blocked_enterprise = net.security == WifiSecurity::Enterprise && !net.saved;
            let need_pw = !net.saved && net.security != WifiSecurity::Open && !blocked_enterprise;
            let mut focus_pw: Option<gtk::PasswordEntry> = None;
            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            let mut clear_pw: Option<gtk::glib::WeakRef<gtk::PasswordEntry>> = None;
            if blocked_enterprise {
                c.append(&wrapped(
                    "802.1X Enterprise requires backend profile setup.",
                    &["dim", "reason"],
                ));
            } else {
                let pw_in = gtk::PasswordEntry::new();
                pw_in.set_show_peek_icon(true);
                pw_in.set_placeholder_text(Some("Passphrase"));
                let auto_chk = gtk::CheckButton::with_label("Auto-connect");
                auto_chk.set_active(true);
                if need_pw {
                    c.append(&pw_in);
                    c.append(&auto_chk);
                    c.append(&wrapped(
                        "Sent straight to the backend Agent over D-Bus; never logged or stored by Tablet.",
                        &["dim", "reason"],
                    ));
                    focus_pw = Some(pw_in.clone());
                    clear_pw = Some(pw_in.downgrade());
                }
                let submit_sel: Rc<dyn Fn()> = {
                    let tx = d.tx().clone();
                    let bd = d.clone();
                    let ssid = net.ssid.clone();
                    let sec = net.security;
                    let p_in = pw_in.downgrade();
                    let a_chk = auto_chk.downgrade();
                    Rc::new(move || {
                        let passphrase = if need_pw {
                            p_in.upgrade().and_then(|p| {
                                let raw = p.text().to_string();
                                p.set_text(""); // Wipe entry immediately.
                                (!raw.is_empty()).then(|| SecretString::new(raw))
                            })
                        } else {
                            None
                        };
                        let auto_connect = a_chk.upgrade().is_none_or(|c| c.is_active());
                        send_async(
                            &tx,
                            Request::WifiConnect {
                                ssid: ssid.clone(),
                                passphrase,
                                security: Some(match sec {
                                    WifiSecurity::Wpa3 => "wpa3".into(),
                                    WifiSecurity::Open => "open".into(),
                                    WifiSecurity::Enterprise => "enterprise".into(),
                                    _ => "wpa2".into(),
                                }),
                                hidden: false,
                                auto_connect,
                            },
                        );
                        bd.set_wifi_selected(None);
                    })
                };
                if need_pw {
                    let ss = submit_sel.clone();
                    pw_in.connect_activate(move |_| ss());
                }
                let go = gtk::Button::with_label("Connect");
                go.set_focus_on_click(false);
                go.add_css_class("primary");
                go.connect_clicked(move |_| submit_sel());
                btns.append(&go);
            }
            let cancel = gtk::Button::with_label("Cancel");
            cancel.set_focus_on_click(false);
            {
                let bd = d.clone();
                let cpw = clear_pw.clone();
                cancel.connect_clicked(move |_| {
                    if let Some(p) = cpw.as_ref().and_then(|w| w.upgrade()) {
                        p.set_text("");
                    }
                    bd.set_wifi_selected(None);
                });
            }
            btns.append(&cancel);
            if net.saved {
                let forget = gtk::Button::with_label("Forget");
                forget.set_widget_name(&format!("wifi:forget:{}", net.ssid));
                forget.set_focus_on_click(false);
                let tx = d.tx().clone();
                let bd = d.clone();
                let ssid = net.ssid.clone();
                let cpw = clear_pw;
                forget.connect_clicked(move |_| {
                    if let Some(p) = cpw.as_ref().and_then(|w| w.upgrade()) {
                        p.set_text("");
                    }
                    send_async(&tx, Request::WifiForget { ssid: ssid.clone() });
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
                }
            }
        } else {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row.add_css_class("net-row");
            if net.portal {
                row.add_css_class("portal");
            }
            let mut meta_parts = vec![];
            if !net.band.is_empty() {
                meta_parts.push(net.band.as_str());
            }
            meta_parts.push(net.security.label());
            if net.saved {
                meta_parts.push("saved");
            }
            if net.portal {
                meta_parts.push("PORTAL");
            }
            let meta = meta_parts.join(" \u{b7} ");
            let name = label(&net.ssid, &["bright", "mono"]);
            name.set_hexpand(true);
            row.append(&name);
            row.append(&label(&meta, &["dim", "mono"]));
            row.append(&label(&format!("{} dBm", net.rssi_dbm), &["dim", "mono"]));
            let pick =
                gtk::Button::with_label(if net.saved || net.security == WifiSecurity::Open {
                    "Join"
                } else {
                    "Select"
                });
            pick.set_widget_name(&format!("wifi:join:{}", net.ssid));
            pick.set_focus_on_click(false);
            pick.add_css_class("flat-chip");
            {
                let bd = d.clone();
                let ssid = net.ssid.clone();
                pick.connect_clicked(move |_| bd.set_wifi_selected(Some(ssid.clone())));
            }
            row.append(&pick);
            content.append(&row);
        }
    }
    if selected.is_some() && !rendered_selected {
        d.clear_wifi_selected_quiet();
    }
}

/// Renders the `Map` tab: live Cairo topology graph colored from `bar_anchor::look::Ink`,
/// click-to-reveal ISP egress IP, and resolver/route table.
pub fn render_map(d: &Rc<Board>, content: &gtk::Box, s: &Snapshot, cfg: &Config) {
    let well = gtk::Box::new(gtk::Orientation::Vertical, 4);
    well.add_css_class("map-well");
    let area = gtk::DrawingArea::new();
    area.set_content_height(190);
    area.set_hexpand(true);
    let snap = s.clone();
    let cfg_c = cfg.clone();
    area.set_draw_func(move |area, cr, w, h| {
        draw_map_topology(area, cr, w as f64, h as f64, &snap, &cfg_c);
    });
    well.append(&area);
    content.append(&well);

    // On-demand ISP egress reveal strip.
    let egress = card(&[]);
    egress.append(&heading(
        "PUBLIC EGRESS (NON-VPN)",
        "REDACTED BY DEFAULT",
        None,
    ));
    let erow = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let ip_text = d
        .egress_ip()
        .unwrap_or_else(|| "Hidden until revealed".into());
    let lbl = label(&ip_text, &["mono", "bright"]);
    lbl.set_hexpand(true);
    erow.append(&lbl);
    if s.network.egress_configured {
        let btn = gtk::Button::with_label(if d.egress_ip().is_some() {
            "Hide"
        } else {
            "Reveal"
        });
        btn.set_widget_name("map:egress");
        btn.set_focus_on_click(false);
        btn.add_css_class("flat-chip");
        let bd = d.clone();
        btn.connect_clicked(move |_| bd.toggle_egress_reveal());
        erow.append(&btn);
    } else {
        erow.append(&label("set network.egress_url", &["dim", "mono"]));
    }
    egress.append(&erow);
    for p in &cfg.profiles {
        for o in &p.outside {
            egress.append(&wrapped(
                &format!("Outside {}: {} ({})", p.name, o.host, o.note),
                &["caution", "reason", "mono"],
            ));
        }
    }
    content.append(&egress);

    // Configured LAN peers with live probe status when matched.
    if !cfg.network.peers.is_empty() {
        let pc = card(&[]);
        pc.append(&heading("LAN PEERS", "CONFIGURED", None));
        for peer in &cfg.network.peers {
            let matched = s.network.lan.as_ref().and_then(|lan| {
                lan.probes.iter().find(|pr| {
                    pr.target
                        .split(':')
                        .next()
                        .is_some_and(|h| h.eq_ignore_ascii_case(&peer.host))
                })
            });
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let name = label(&peer.name, &["bright", "mono"]);
            row.append(&name);
            let mut sub = peer.host.clone();
            if !peer.note.is_empty() {
                sub.push_str(&format!(" \u{b7} {}", peer.note));
            }
            let detail = label(&sub, &["dim", "mono"]);
            detail.set_hexpand(true);
            row.append(&detail);
            if let Some(pr) = matched {
                let txt = if pr.ok {
                    format!("{} ms \u{2713}", pr.ms)
                } else {
                    "down \u{2717}".into()
                };
                row.append(&label(&txt, &["mono", if pr.ok { "go" } else { "stop" }]));
            }
            pc.append(&row);
        }
        content.append(&pc);
    }

    // Live Resolver & Route Table.
    let rc = card(&[]);
    rc.append(&heading(
        "RESOLVER & ROUTES",
        &s.network.resolver.mode.to_uppercase(),
        None,
    ));
    for rl in &s.network.resolver.links {
        let servers = if rl.servers.is_empty() {
            "-".to_string()
        } else {
            rl.servers.join(",")
        };
        let domains = if rl.domains.is_empty() {
            if rl.default_route {
                "default".to_string()
            } else {
                "-".to_string()
            }
        } else {
            rl.domains.join(" ")
        };
        let line = format!("{:<8} dns={servers}  domains={domains}", rl.device);
        rc.append(&wrapped(&line, &["mono", "reason"]));
    }
    for rt in s.network.routes.iter().take(12) {
        let gw = rt
            .gateway
            .as_deref()
            .map(|g| format!(" via {g}"))
            .unwrap_or_default();
        rc.append(&label(
            &format!("{} -> {}{} (m{})", rt.dst, rt.device, gw, rt.metric),
            &["dim", "mono"],
        ));
    }
    content.append(&rc);
}

fn draw_map_topology(
    area: &gtk::DrawingArea,
    cr: &gtk::cairo::Context,
    w: f64,
    h: f64,
    s: &Snapshot,
    cfg: &Config,
) {
    let ink = bar_anchor::look::Ink::of(area);
    let set = |c: (f64, f64, f64), a: f64| cr.set_source_rgba(c.0, c.1, c.2, a);
    let rrect = |cr: &gtk::cairo::Context, x: f64, y: f64, rw: f64, rh: f64, r: f64| {
        let d = std::f64::consts::PI / 180.0;
        cr.new_sub_path();
        cr.arc(x + rw - r, y + r, r, -90.0 * d, 0.0);
        cr.arc(x + rw - r, y + rh - r, r, 0.0, 90.0 * d);
        cr.arc(x + r, y + rh - r, r, 90.0 * d, 180.0 * d);
        cr.arc(x + r, y + r, r, 180.0 * d, 270.0 * d);
        cr.close_path();
    };

    // Host core box on left.
    let host_x = 8.0;
    let host_w = (w * 0.24).clamp(78.0, 118.0);
    let host_y = h * 0.26;
    let host_h = h * 0.48;
    rrect(cr, host_x, host_y, host_w, host_h, 8.0);
    set(ink.tile, 1.0);
    let _ = cr.fill_preserve();
    set(ink.border, 1.0);
    cr.set_line_width(1.2);
    let _ = cr.stroke();
    set(ink.bright, 1.0);
    cr.set_font_size(10.0);
    cr.move_to(host_x + 8.0, host_y + 20.0);
    let _ = cr.show_text("HOST");
    set(ink.frost, 1.0);
    cr.set_font_size(8.5);
    cr.move_to(host_x + 8.0, host_y + 36.0);
    let mode = if s.network.resolver.mode.is_empty() {
        "resolver"
    } else {
        &s.network.resolver.mode
    };
    let _ = cr.show_text(&format!("dns: {mode}"));
    set(ink.dim, 1.0);
    cr.move_to(host_x + 8.0, host_y + 52.0);
    let _ = cr.show_text(&format!("{} links", s.network.links.len()));
    cr.move_to(host_x + 8.0, host_y + 66.0);
    let _ = cr.show_text(&format!("{} routes", s.network.routes.len()));

    // Center column: up to 4 interfaces.
    let mid_x = host_x + host_w + 20.0;
    let mid_w = (w * 0.30).clamp(96.0, 145.0);
    let shown: Vec<_> = s.network.links.iter().take(4).collect();
    let count = shown.len().max(1);
    let gap = 8.0;
    let box_h = ((h - 20.0) - gap * (count as f64 - 1.0)) / count as f64;
    let dst_x = mid_x + mid_w + 22.0;
    let dst_w = (w - dst_x - 8.0).max(80.0);

    for (i, link) in shown.iter().enumerate() {
        let y = 10.0 + i as f64 * (box_h + gap);
        let cy = y + box_h * 0.5;
        let accent = if link.kind.is_tunnel() && link.carrier {
            ink.frost
        } else if link.degraded_speed {
            ink.caution
        } else if link.carrier {
            ink.go
        } else {
            ink.idle
        };
        // Host -> interface spline.
        cr.set_line_width(if link.carrier { 1.8 } else { 1.0 });
        set(accent, if link.carrier { 0.85 } else { 0.35 });
        cr.move_to(host_x + host_w, host_y + host_h * 0.5);
        cr.curve_to(
            host_x + host_w + 10.0,
            host_y + host_h * 0.5,
            mid_x - 10.0,
            cy,
            mid_x,
            cy,
        );
        let _ = cr.stroke();

        rrect(cr, mid_x, y, mid_w, box_h, 7.0);
        set(ink.panel, 0.95);
        let _ = cr.fill_preserve();
        set(accent, if link.carrier { 0.85 } else { 0.45 });
        cr.set_line_width(1.2);
        let _ = cr.stroke();
        set(ink.bright, 1.0);
        cr.set_font_size(9.5);
        cr.move_to(mid_x + 7.0, y + 15.0);
        let _ = cr.show_text(&link.name);
        set(ink.dim, 1.0);
        cr.set_font_size(7.8);
        cr.move_to(mid_x + 7.0, y + 27.0);
        let detail = link
            .speed_label()
            .or_else(|| link.primary_addr().map(str::to_string))
            .unwrap_or_else(|| link.oper.as_str().to_string());
        let _ = cr.show_text(&detail);

        // Right-side destination spline & label for active links.
        if link.carrier {
            let (dy, dlabel, dsub, dcol) = if link.kind.is_tunnel() {
                let zones = s
                    .profiles
                    .iter()
                    .find(|p| {
                        p.session
                            .as_ref()
                            .is_some_and(|sess| sess.device == link.name)
                    })
                    .and_then(|p| cfg.profile(&p.name))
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
                    .unwrap_or_else(|| "split tunnel".into());
                (h * 0.68, "VPN ZONES", zones, ink.frost)
            } else if link.default_route {
                (
                    h * 0.24,
                    "LAN + ISP EGRESS",
                    s.network
                        .default_gateway
                        .clone()
                        .unwrap_or_else(|| "default route".into()),
                    ink.go,
                )
            } else {
                continue;
            };
            cr.set_line_width(1.8);
            set(dcol, 0.82);
            cr.move_to(mid_x + mid_w, cy);
            cr.curve_to(mid_x + mid_w + 11.0, cy, dst_x - 11.0, dy, dst_x, dy);
            let _ = cr.stroke();
            let dh = (h * 0.34).min(58.0);
            rrect(cr, dst_x, dy - dh * 0.5, dst_w, dh, 7.0);
            set(ink.tile, 0.95);
            let _ = cr.fill_preserve();
            set(dcol, 0.72);
            cr.set_line_width(1.1);
            let _ = cr.stroke();
            set(dcol, 1.0);
            cr.set_font_size(8.6);
            cr.move_to(dst_x + 7.0, dy - 4.0);
            let _ = cr.show_text(dlabel);
            set(ink.fg, 0.92);
            cr.set_font_size(7.6);
            cr.move_to(dst_x + 7.0, dy + 10.0);
            let clipped: String = dsub.chars().take(24).collect();
            let _ = cr.show_text(&clipped);
        }
    }
}

/// Renders LAN probes, PHY link counters, and global `systemd-resolved` state
/// at the top of `Checks`.
pub fn checks_network_cards(s: &Snapshot) -> Vec<gtk::Box> {
    let mut out = vec![];
    if let Some(lan) = &s.network.lan {
        let c = card(&[]);
        c.append(&heading("LAN & PORTAL PROBES", "ACTIVE LINK", None));
        if let Some(ms) = lan.portal_ms {
            let txt = match &lan.portal {
                PortalState::Clear => format!("captive portal check clear ({ms} ms)"),
                PortalState::Suspected => format!("portal check unexpected response ({ms} ms)"),
                PortalState::Captive { portal_host } => {
                    format!("captive portal intercepted ({portal_host})")
                }
            };
            c.append(&label(
                &txt,
                &[
                    "mono",
                    if matches!(lan.portal, PortalState::Clear) {
                        "go"
                    } else {
                        "burn"
                    },
                ],
            ));
        }
        if let (Some(ok), Some(ms)) = (lan.dns_ok, lan.dns_ms) {
            c.append(&label(
                &format!(
                    "gateway DNS port 53: {} ({ms} ms)",
                    if ok { "ok" } else { "unreachable" }
                ),
                &["mono", if ok { "go" } else { "stop" }],
            ));
        }
        for pr in &lan.probes {
            let status = if pr.ok {
                format!("\u{2713} {}  {} ms", pr.target, pr.ms)
            } else {
                format!(
                    "\u{2717} {}  {}",
                    pr.target,
                    pr.error.as_deref().unwrap_or("no answer")
                )
            };
            c.append(&label(
                &status,
                &["mono", if pr.ok { "go" } else { "stop" }],
            ));
        }
        out.push(c);
    }

    let phys: Vec<_> = s
        .network
        .links
        .iter()
        .filter(|l| l.kind.is_physical() || l.kind.is_tunnel())
        .collect();
    if !phys.is_empty() {
        let c = card(&[]);
        c.append(&heading("LINK COUNTERS & PHY", "SYSFS", None));
        for l in phys {
            let spd = l.speed_label().unwrap_or_else(|| l.oper.as_str().into());
            let max = l
                .max_speed_mbps
                .map(|m| format!(" (max {m})"))
                .unwrap_or_default();
            c.append(&label(
                &format!(
                    "{}  {spd}{max}  mtu {}  err {}/{}  drop {} ({}/m)",
                    l.name,
                    l.mtu,
                    l.counters.rx_errors,
                    l.counters.tx_errors,
                    l.counters.rx_dropped,
                    l.counters.rx_dropped_per_min,
                ),
                &["mono", if l.degraded_speed { "caution" } else { "fg" }],
            ));
            c.append(&label(
                &format!(
                    "  rx {} / tx {}",
                    bytes(l.counters.rx_bytes as f64),
                    bytes(l.counters.tx_bytes as f64)
                ),
                &["dim", "mono"],
            ));
        }
        out.push(c);
    }
    out
}

/// Additional Doctor card covering network backend, LLMNR, and legacy udev hook overlap.
pub fn doctor_network_card(s: &Snapshot, cfg: &Config) -> gtk::Box {
    let c = card(&[]);
    c.append(&heading(
        "NETWORK STACK",
        &s.network.backend.to_uppercase(),
        None,
    ));
    c.append(&label(
        &format!(
            "resolver: {}  LLMNR={}  mDNS={}",
            if s.network.resolver.mode.is_empty() {
                "unknown"
            } else {
                &s.network.resolver.mode
            },
            s.network.resolver.llmnr_global.as_deref().unwrap_or("-"),
            s.network.resolver.mdns_global.as_deref().unwrap_or("-"),
        ),
        &["mono", "fg"],
    ));
    c.append(&label(
        &format!(
            "wi-fi backend: {}  egress_url: {}",
            if s.network.wifi.backend.is_empty() {
                "none"
            } else {
                &s.network.wifi.backend
            },
            if s.network.egress_configured {
                "configured"
            } else {
                "not set"
            }
        ),
        &["dim", "mono"],
    ));
    if s.network.udev_dns_hook && cfg.profiles.iter().any(|p| p.apply_dns) {
        c.append(&wrapped(
            "Legacy 80-openvpn3-tun-dns.rules udev hook is still present; safe to remove after verifying native apply_dns on reconnect.",
            &["caution", "reason"],
        ));
    }
    c
}
