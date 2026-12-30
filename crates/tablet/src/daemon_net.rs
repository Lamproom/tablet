//! Unified network orchestration helpers for the daemon: netlink snapshots,
//! resolved/networkd/Wi-Fi aggregation, LAN/captive-portal checks, WireGuard
//! session folding, on-demand egress lookup, and 6-stage `tablet why` tracing.

use crate::daemon::{Daemon, refresh};
use anyhow::{Result, anyhow};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tablet_core::checks::{self, Probe};
use tablet_core::config::Config;
use tablet_core::model::Phase;
use tablet_core::network::{
    LanCheck, NetworkSnapshot, PortalState, dns_scope_for_host, route_lookup,
};
use tablet_core::now;
use tablet_core::openvpn::Session;
use tablet_core::protocol::SecretString;
use tablet_core::route::{self, Route, TraceReport, TraceStage};

type Shared = Arc<Daemon>;

#[cfg(target_os = "linux")]
pub const UDEV_DNS_HOOK: &str = "/etc/udev/rules.d/80-openvpn3-tun-dns.rules";

#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
pub struct NetHub {
    sampler: crate::driver::netlink::NetlinkSampler,
    lan_wake: Arc<(Mutex<bool>, Condvar)>,
    refresh_lock: Arc<Mutex<()>>,
    details: Arc<DetailsHub>,
}

#[cfg(not(target_os = "linux"))]
#[derive(Clone, Default)]
pub struct NetHub {
    lan_wake: Arc<(Mutex<bool>, Condvar)>,
}

impl NetHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trigger_lan_check(&self) {
        let (lock, cv) = &*self.lan_wake;
        let mut pending = lock.lock().unwrap_or_else(|e| e.into_inner());
        *pending = true;
        cv.notify_one();
    }

    /// Waits up to `timeout` for a context-change LAN check trigger.
    /// Returns `true` when woken early by a trigger, `false` on timeout.
    pub fn wait_lan_check(&self, timeout: Duration) -> bool {
        let (lock, cv) = &*self.lan_wake;
        let mut pending = lock.lock().unwrap_or_else(|e| e.into_inner());
        if *pending {
            *pending = false;
            return true;
        }
        let (mut guard, _) = cv
            .wait_timeout_while(pending, timeout, |p| !*p)
            .unwrap_or_else(|e| e.into_inner());
        let woken = *guard;
        *guard = false;
        woken
    }

    /// Starts the reader of the services. Call it before the first refresh.
    pub fn start_details(&self, d: Shared) {
        #[cfg(target_os = "linux")]
        {
            let hub = self.details.clone();
            let _ = std::thread::Builder::new()
                .name("net-details".into())
                .spawn(move || hub.run(&d));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = d;
    }

    pub fn start_watcher(&self, d: Shared) {
        #[cfg(target_os = "linux")]
        {
            crate::driver::netlink::spawn_watcher(Arc::new(move || {
                refresh_soon(&d);
            }));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = d;
    }
}

/// What the services know beyond the kernel: Wi-Fi and who manages each
/// link. A field is `None` when its service did not answer, and what was
/// known of it stays.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Details {
    wifi: Option<tablet_core::network::WifiState>,
    networkd: Option<crate::driver::networkd::Links>,
}

/// Which reads of the services were asked for.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Turns {
    asked: u64,
    done: u64,
    /// Somebody is waiting for one.
    now: bool,
}

/// The one reader of the services. One that hangs takes its 2 seconds here,
/// and never holds up what the kernel says.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct DetailsHub {
    turns: Mutex<Turns>,
    cv: Condvar,
}

/// The least time between two reads of the services that nobody waits for:
/// containers coming and going change links many times a second.
#[cfg(target_os = "linux")]
const DETAILS_GAP: Duration = Duration::from_secs(1);

/// How long a command waits for the services before it answers with what
/// there is.
#[cfg(target_os = "linux")]
const DETAILS_WAIT: Duration = Duration::from_secs(4);

#[cfg(target_os = "linux")]
impl DetailsHub {
    fn lock(&self) -> std::sync::MutexGuard<'_, Turns> {
        self.turns.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ask(&self) {
        self.lock().asked += 1;
        self.cv.notify_all();
    }

    /// Asks, and waits for the answer up to `timeout`.
    fn wait(&self, timeout: Duration) {
        let mut t = self.lock();
        t.asked += 1;
        t.now = true;
        let turn = t.asked;
        self.cv.notify_all();
        let _ = self.cv.wait_timeout_while(t, timeout, |t| t.done < turn);
    }

    fn run(&self, d: &Shared) {
        let mut conn: Option<zbus::Connection> = None;
        let mut known = Known::default();
        loop {
            let turn = {
                let mut t = self
                    .cv
                    .wait_while(self.lock(), |t| t.asked == t.done)
                    .unwrap_or_else(|e| e.into_inner());
                t.now = false;
                t.asked
            };
            let began = Instant::now();
            if !conn.as_ref().is_some_and(crate::driver::dbus::bus_alive) {
                conn = match crate::driver::dbus::connect_timeout(crate::driver::dbus::HUNG) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        log!("tablet: system bus for network snapshot: {e:#}");
                        None
                    }
                };
            }
            if let Some(c) = &conn {
                read_details(d, c, &mut known);
            }
            self.lock().done = turn;
            self.cv.notify_all();
            let gap = DETAILS_GAP.saturating_sub(began.elapsed());
            let _ = self.cv.wait_timeout_while(self.lock(), gap, |t| !t.now);
        }
    }
}

/// What the services said that does not change with every event.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct Known {
    links: std::collections::HashMap<i32, String>,
    nm: crate::driver::wifi::NmKnown,
}

/// Asks each service, and publishes what it says before the next is asked:
/// one that hangs holds up only those after it.
#[cfg(target_os = "linux")]
fn read_details(d: &Shared, conn: &zbus::Connection, known: &mut Known) {
    let (backend, names, default, physical, blocked) = {
        let st = d.lock();
        let net = st.m.network();
        (
            st.m.cfg.network.backend.clone(),
            net.links
                .iter()
                .map(|l| (l.ifindex, l.name.clone()))
                .collect(),
            net.default_link().map(|l| l.ifindex),
            net.links
                .iter()
                .filter(|l| l.kind.is_physical() || l.default_route)
                .map(|l| l.ifindex)
                .collect::<Vec<i32>>(),
            net.wifi.rfkill_blocked,
        )
    };
    if let Some(r) = crate::driver::resolved::summary(conn, &names, default) {
        publish(d, |net| net.resolver = r);
    }
    let networkd = crate::driver::networkd::links(conn, &physical, &mut known.links);
    publish(d, |net| {
        merge(
            net,
            Details {
                networkd,
                wifi: None,
            },
        )
    });
    if let Some(w) = crate::driver::wifi::read(conn, &backend, blocked, &mut known.nm) {
        publish(d, |net| {
            // Who manages a link is told again, for the Wi-Fi's own.
            let networkd = net.backend.starts_with("networkd").then(|| {
                net.links
                    .iter()
                    .filter_map(|l| Some((l.ifindex, known.links.get(&l.ifindex)?.clone())))
                    .collect()
            });
            merge(
                net,
                Details {
                    networkd: Some(networkd),
                    wifi: Some(w),
                },
            )
        });
    }
}

#[cfg(target_os = "linux")]
fn merge(net: &mut NetworkSnapshot, d: Details) {
    if let Some(w) = d.wifi {
        let blocked = net.wifi.rfkill_blocked;
        net.wifi = w;
        net.wifi.rfkill_blocked = blocked;
    }
    let wifi = &net.wifi;
    // One that did not answer manages what it managed.
    let runs = match &d.networkd {
        Some(links) => links.is_some(),
        None => net.backend.starts_with("networkd"),
    };
    if let Some(links) = d.networkd {
        let managed = links.unwrap_or_default();
        for l in &mut net.links {
            l.managed_by = match managed.get(&l.ifindex).map(String::as_str) {
                Some("unmanaged") => {
                    if wifi.backend != "none" && wifi.device.as_deref() == Some(l.name.as_str()) {
                        wifi.backend.clone()
                    } else {
                        "unmanaged".into()
                    }
                }
                Some(_) => "networkd".into(),
                None if wifi.backend == "networkmanager" => "networkmanager".into(),
                None => "kernel".into(),
            };
        }
    }
    net.backend = match (runs, wifi.backend.as_str()) {
        (true, "iwd") => "networkd+iwd",
        (true, "networkmanager") => "networkd+nm",
        (true, _) => "networkd",
        (false, "networkmanager") => "networkmanager",
        (false, "iwd") => "iwd",
        _ => "netlink",
    }
    .to_string();
}

/// Folds active WireGuard links matching `[[profile]]` `wg` entries into an
/// existing openvpn3 scan result.
#[cfg(target_os = "linux")]
pub fn fold_wireguard(cfg: &Config, links: &[tablet_core::network::LinkView]) -> Vec<Session> {
    crate::driver::wireguard::sessions(cfg, links)
}

#[cfg(not(target_os = "linux"))]
pub fn fold_wireguard(_cfg: &Config, _links: &[tablet_core::network::LinkView]) -> Vec<Session> {
    vec![]
}

#[cfg(target_os = "linux")]
fn wg_link_states(cfg: &Config, net: &NetworkSnapshot) -> Vec<(String, bool)> {
    cfg.profiles
        .iter()
        .filter(|p| p.is_wg())
        .map(|p| {
            let dev = p.wg_device();
            let up = net
                .links
                .iter()
                .find(|l| l.name == dev && l.kind == tablet_core::network::LinkKind::WireGuard)
                .map(|l| l.admin_up)
                .unwrap_or(false);
            (dev, up)
        })
        .collect()
}

type NetCtx = (bool, Option<String>, Option<String>, Option<String>);

fn net_ctx(net: &NetworkSnapshot) -> NetCtx {
    (
        net.online,
        net.default_device.clone(),
        net.default_gateway.clone(),
        net.wifi.active_ssid.clone(),
    )
}

/// Changes the network the model has, and follows up on what that means: the
/// WireGuard sessions are links, and a new network is checked.
#[cfg(target_os = "linux")]
fn publish(d: &Shared, change: impl FnOnce(&mut NetworkSnapshot)) {
    let (wg_moved, moved) = {
        let mut st = d.lock();
        let cfg = st.m.cfg.clone();
        let mut net = st.m.network().clone();
        let (ctx, wg) = (net_ctx(&net), wg_link_states(&cfg, &net));
        change(&mut net);
        if net == *st.m.network() {
            return;
        }
        let after = net_ctx(&net);
        let moved = after != ctx && after.0;
        let wg_moved = wg_link_states(&cfg, &net) != wg;
        // The machine may have slept since the last refresh.
        let wall = now();
        st.m.set_clock(wall - crate::daemon::mono());
        st.m.set_network(net, wall);
        if !st.m.network().portal_page {
            st.portal_url = None;
        }
        refresh(d, &mut st);
        (wg_moved, moved)
    };
    if wg_moved {
        d.mark_all();
    }
    if moved {
        d.net.trigger_lan_check();
    }
}

/// The links and routes, from the kernel: it always answers, so losing the
/// network shows at once whatever the services are doing.
#[cfg(target_os = "linux")]
fn refresh_kernel(d: &Shared) {
    let _guard = d.net.refresh_lock.lock().unwrap_or_else(|e| e.into_inner());
    let tunnels = crate::daemon::tunnels(&d.lock());
    let tunnels: Vec<&str> = tunnels.iter().map(String::as_str).collect();
    let raw = match d.net.sampler.snapshot(&tunnels) {
        Ok(raw) => raw,
        Err(e) => {
            log!("tablet: netlink snapshot: {e:#}");
            return;
        }
    };
    let udev_dns_hook = std::path::Path::new(UDEV_DNS_HOOK).exists();
    let egress_configured = !d.lock().m.cfg.network.egress_url.is_empty();
    publish(d, |net| {
        let managed: std::collections::HashMap<i32, String> = net
            .links
            .drain(..)
            .map(|l| (l.ifindex, l.managed_by))
            .collect();
        net.links = raw.links;
        for l in &mut net.links {
            l.managed_by = managed
                .get(&l.ifindex)
                .cloned()
                .unwrap_or_else(|| "kernel".into());
        }
        if net.backend.is_empty() {
            net.backend = "netlink".into();
            net.wifi.backend = "none".into();
        }
        net.wifi.rfkill_blocked = raw.rfkill_wifi_blocked;
        net.routes = raw.routes;
        net.online = raw.online;
        net.default_device = raw.default_device;
        net.default_gateway = raw.default_gateway;
        net.udev_dns_hook = udev_dns_hook;
        net.egress_configured = egress_configured;
    });
}

/// Reads the network again: the kernel at once, the services in their own
/// time.
#[cfg(target_os = "linux")]
pub fn refresh_soon(d: &Shared) {
    refresh_kernel(d);
    d.net.details.ask();
}

#[cfg(not(target_os = "linux"))]
pub fn refresh_soon(_d: &Shared) {}

/// Reads the network again and waits for the services, as long as they
/// answer in time.
#[cfg(target_os = "linux")]
pub fn refresh_network(d: &Shared) {
    refresh_kernel(d);
    d.net.details.wait(DETAILS_WAIT);
}

#[cfg(not(target_os = "linux"))]
pub fn refresh_network(_d: &Shared) {}

pub fn run_lan_check(d: &Shared) {
    let (look, lan_probes, peers, portal_url, timeout, start_ctx) = {
        let mut st = d.lock();
        let look = st.lan_looks.begin();
        let net = st.m.network();
        (
            look,
            st.m.cfg.network.lan_probes.clone(),
            st.m.cfg.network.peers.clone(),
            st.m.cfg.network.portal_url.clone(),
            Duration::from_secs(st.m.cfg.checks.timeout.max(1)),
            net_ctx(net),
        )
    };
    if !start_ctx.0 {
        return;
    }
    let default_dev = start_ctx.1.clone();
    let default_gw = start_ctx.2.clone();
    let handles: Vec<_> = lan_probes
        .into_iter()
        .map(|t| {
            let opt = tablet_core::view::is_optional_probe(&t, &peers);
            std::thread::spawn(move || {
                let mut pr = checks::probe(&t, timeout);
                pr.optional = opt;
                pr
            })
        })
        .collect();
    let probes: Vec<Probe> = handles.into_iter().filter_map(|h| h.join().ok()).collect();
    let (portal_res, portal_ms) =
        crate::driver::portal::check_portal(&portal_url, timeout.min(Duration::from_secs(3)));
    let (dns_ms, dns_ok) = default_gw
        .as_deref()
        .map(|gw| {
            let target = match gw.parse::<IpAddr>() {
                Ok(IpAddr::V4(v4)) => format!("{v4}:53"),
                Ok(IpAddr::V6(v6)) => {
                    if (v6.segments()[0] & 0xffc0) == 0xfe80
                        && let Some(dev) = default_dev.as_deref()
                    {
                        format!("[{v6}%{dev}]:53")
                    } else {
                        format!("[{v6}]:53")
                    }
                }
                Err(_) => format!("{gw}:53"),
            };
            let start = Instant::now();
            let p = checks::probe(&target, timeout.min(Duration::from_secs(2)));
            (Some(start.elapsed().as_millis() as u64), Some(p.ok))
        })
        .unwrap_or((None, None));
    let has_portal_url = portal_res.url.is_some();
    let check = LanCheck {
        at: now(),
        probes,
        portal: portal_res.state,
        portal_ms,
        dns_ms,
        dns_ok,
    };
    let mut st = d.lock();
    // Drop stale results if the active link, gateway, or SSID changed mid-check.
    if net_ctx(st.m.network()) != start_ctx || !st.lan_looks.end(look) {
        return;
    }
    // A check that failed says nothing of the page there was.
    let unsure = check.portal == PortalState::Suspected && st.m.network().is_captive();
    if !unsure {
        st.portal_url = portal_res.url;
    }
    st.m.set_lan_check(check, has_portal_url, now());
    refresh(d, &mut st);
}

pub fn open_portal(d: &Shared) -> Result<String> {
    let (url, opener) = {
        let st = d.lock();
        (st.portal_url.clone(), st.m.cfg.openvpn3.opener.clone())
    };
    let Some(url) = url else {
        return Err(anyhow!("no captive portal sign-in page is waiting"));
    };
    crate::daemon::open_with(d, &opener, &url)?;
    Ok("opened captive portal sign-in".into())
}

pub fn reveal_egress(d: &Shared) -> Result<String> {
    let (url, dev, timeout) = {
        let st = d.lock();
        (
            st.m.cfg.network.egress_url.clone(),
            st.m.network().default_device.clone(),
            Duration::from_secs(st.m.cfg.checks.timeout.clamp(1, 10)),
        )
    };
    crate::driver::portal::fetch_egress_ip(&url, dev.as_deref(), timeout)
}

#[cfg(target_os = "linux")]
pub fn wifi_power(d: &Shared, enabled: bool) -> Result<String> {
    let pref = d.lock().m.cfg.network.backend.clone();
    let conn = crate::driver::dbus::connect()?;
    crate::driver::wifi::set_power(&conn, &pref, enabled)?;
    refresh_network(d);
    Ok(if enabled {
        "Wi-Fi radio enabled".into()
    } else {
        "Wi-Fi radio disabled".into()
    })
}

#[cfg(not(target_os = "linux"))]
pub fn wifi_power(_d: &Shared, _enabled: bool) -> Result<String> {
    Err(anyhow!("Wi-Fi control is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn wifi_scan(d: &Shared) -> Result<()> {
    let pref = d.lock().m.cfg.network.backend.clone();
    let conn = crate::driver::dbus::connect()?;
    crate::driver::wifi::scan(&conn, &pref)?;
    // The call returns when the scan begins. What it finds comes in over
    // the next seconds, so look again until the backend says it is done.
    let before = d.lock().m.network().wifi.last_scan;
    let d = d.clone();
    std::thread::spawn(move || {
        for n in 0..SCAN_LOOKS {
            std::thread::sleep(Duration::from_secs(1));
            refresh_network(&d);
            // An iwd scan takes a moment to be seen as one.
            let done = {
                let st = d.lock();
                let wifi = &st.m.network().wifi;
                if wifi.backend == "iwd" {
                    !wifi.scanning
                } else {
                    wifi.last_scan != before
                }
            };
            if n >= 2 && done {
                break;
            }
        }
    });
    Ok(())
}

/// How many times, a second apart, a scan is looked at for what it found.
#[cfg(target_os = "linux")]
const SCAN_LOOKS: u32 = 10;

#[cfg(not(target_os = "linux"))]
pub fn wifi_scan(_d: &Shared) -> Result<()> {
    Err(anyhow!("Wi-Fi scanning is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn wifi_connect(
    d: &Shared,
    ssid: String,
    passphrase: Option<SecretString>,
    security: Option<String>,
    hidden: bool,
    auto_connect: bool,
) -> Result<String> {
    let pref = d.lock().m.cfg.network.backend.clone();
    // iwd's Connect blocks through association and DHCP (up to ~30s).
    let conn = crate::driver::dbus::connect_timeout(Duration::from_secs(25))?;
    crate::driver::wifi::connect(
        &conn,
        &pref,
        &ssid,
        passphrase,
        security.as_deref(),
        hidden,
        auto_connect,
    )?;
    refresh_network(d);
    d.net.trigger_lan_check();
    Ok(format!("connecting to {ssid}"))
}

#[cfg(not(target_os = "linux"))]
pub fn wifi_connect(
    _d: &Shared,
    _ssid: String,
    _passphrase: Option<SecretString>,
    _security: Option<String>,
    _hidden: bool,
    _auto_connect: bool,
) -> Result<String> {
    Err(anyhow!("Wi-Fi control is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn wifi_disconnect(d: &Shared) -> Result<String> {
    let pref = d.lock().m.cfg.network.backend.clone();
    let conn = crate::driver::dbus::connect()?;
    crate::driver::wifi::disconnect(&conn, &pref)?;
    refresh_network(d);
    Ok("Wi-Fi disconnected".into())
}

#[cfg(not(target_os = "linux"))]
pub fn wifi_disconnect(_d: &Shared) -> Result<String> {
    Err(anyhow!("Wi-Fi control is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn wifi_forget(d: &Shared, ssid: String) -> Result<String> {
    let pref = d.lock().m.cfg.network.backend.clone();
    let conn = crate::driver::dbus::connect()?;
    crate::driver::wifi::forget(&conn, &pref, &ssid)?;
    refresh_network(d);
    Ok(format!("forgot {ssid}"))
}

#[cfg(not(target_os = "linux"))]
pub fn wifi_forget(_d: &Shared, _ssid: String) -> Result<String> {
    Err(anyhow!("Wi-Fi control is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn wifi_auto_connect(d: &Shared, ssid: String, enabled: bool) -> Result<String> {
    let pref = d.lock().m.cfg.network.backend.clone();
    let conn = crate::driver::dbus::connect()?;
    crate::driver::wifi::set_auto_connect(&conn, &pref, &ssid, enabled)?;
    refresh_network(d);
    Ok(format!(
        "auto-connect {} for {ssid}",
        if enabled { "enabled" } else { "disabled" }
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn wifi_auto_connect(_d: &Shared, _ssid: String, _enabled: bool) -> Result<String> {
    Err(anyhow!("Wi-Fi control is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn link_renew(d: &Shared, device: String) -> Result<String> {
    let conn = crate::driver::dbus::connect()?;
    crate::driver::networkd::renew(&conn, &device)?;
    refresh_network(d);
    Ok(format!("renewed DHCP on {device}"))
}

#[cfg(not(target_os = "linux"))]
pub fn link_renew(_d: &Shared, _device: String) -> Result<String> {
    Err(anyhow!("DHCP renew is Linux only"))
}

#[cfg(target_os = "linux")]
pub fn link_reconfigure(d: &Shared, device: String) -> Result<String> {
    let conn = crate::driver::dbus::connect()?;
    crate::driver::networkd::reconfigure(&conn, &device)?;
    refresh_network(d);
    Ok(format!("reconfigured {device}"))
}

#[cfg(not(target_os = "linux"))]
pub fn link_reconfigure(_d: &Shared, _device: String) -> Result<String> {
    Err(anyhow!("link reconfigure is Linux only"))
}

/// Runs the 6-stage `tablet why <target>` diagnostic trace against the live
/// config, resolver scopes, kernel routing table, captive portal status, and
/// VPN profiles.
pub fn why_trace(d: &Shared, target: &str) -> TraceReport {
    refresh_network(d);
    let (cfg, snap, cfg_error) = {
        let st = d.lock();
        (st.m.cfg.clone(), st.m.snap.clone(), st.m.cfg_error.clone())
    };
    let mut report = TraceReport {
        target: target.to_string(),
        host: route::host_of(target),
        portal: snap.network.is_captive(),
        ..Default::default()
    };
    if let Some(e) = cfg_error {
        report.exit_code = 1;
        report.summary =
            format!("the config is broken, so there is no telling which profile that needs: {e}");
        return report;
    }

    // Resolve named LAN peer aliases first (`nas` -> `192.0.2.50`).
    let peer = cfg
        .network
        .peers
        .iter()
        .find(|p| {
            p.name.eq_ignore_ascii_case(&report.host) || p.host.eq_ignore_ascii_case(&report.host)
        })
        .cloned();
    let lookup_host = peer
        .as_ref()
        .map(|p| route::host_of(&p.host))
        .unwrap_or_else(|| report.host.clone());

    let mut stages = vec![];

    // Stage 1: Policy match (VPN zone, outside rule, LAN peer, or direct).
    let matched = route::why(&cfg, target);
    match &matched {
        Route::Through { profiles, zone } => {
            report.profile = profiles.first().cloned();
            report.zone = Some(zone.clone());
            stages.push(TraceStage {
                stage: "match".into(),
                ok: Some(true),
                detail: format!("zone {zone} -> {}", profiles.join(" or ")),
            });
        }
        Route::Outside { profile, note } => {
            report.profile = Some(profile.clone());
            report.outside_note = Some(note.clone());
            stages.push(TraceStage {
                stage: "match".into(),
                ok: None,
                detail: format!("outside {profile}: {note}"),
            });
        }
        Route::Unknown if peer.is_some() => {
            let p = peer.as_ref().unwrap();
            stages.push(TraceStage {
                stage: "match".into(),
                ok: Some(true),
                detail: format!(
                    "LAN peer {} ({}{})",
                    p.name,
                    p.host,
                    if p.note.is_empty() {
                        String::new()
                    } else {
                        format!(", {}", p.note)
                    }
                ),
            });
        }
        Route::Unknown => {
            stages.push(TraceStage {
                stage: "match".into(),
                ok: None,
                detail: "no VPN zone claims it (direct route)".into(),
            });
        }
    }

    // Stage 2: DNS resolver scope.
    if let Some((link, domain)) = dns_scope_for_host(&snap.network.resolver, &lookup_host) {
        report.resolver_link = Some(link.device.clone());
        report.resolver_servers = link.servers.clone();
        stages.push(TraceStage {
            stage: "dns".into(),
            ok: Some(true),
            detail: format!("{} via {} ({domain})", link.servers.join(", "), link.device),
        });
    } else if !snap.network.resolver.links.is_empty() {
        stages.push(TraceStage {
            stage: "dns".into(),
            ok: Some(false),
            detail: "no active resolver scope matched".into(),
        });
    }

    // Stage 3: Address lookup (skipped for off VPN zones, including peer aliases, to avoid leaking lookups).
    let peer_match = peer.as_ref().map(|p| route::why(&cfg, &p.host));
    let peer_blocked = matches!(
        (&matched, &peer_match),
        (Route::Unknown, Some(Route::Through { profiles, .. }))
            if !profiles.iter().any(|n| snap.profile(n).is_some_and(|p| p.phase == Phase::Held))
    );
    let skip_lookup = peer_blocked
        || matches!(&matched, Route::Through { profiles, .. } if {
            !profiles.iter().any(|n| snap.profile(n).is_some_and(|p| p.phase == Phase::Held))
        });
    let resolved: Vec<IpAddr> = if skip_lookup {
        stages.push(TraceStage {
            stage: "addr".into(),
            ok: None,
            detail: if peer_blocked {
                "skipped (peer host VPN zone is not connected)".into()
            } else {
                "skipped (VPN is not connected)".into()
            },
        });
        vec![]
    } else if let Ok(ip) = lookup_host.parse::<IpAddr>() {
        stages.push(TraceStage {
            stage: "addr".into(),
            ok: Some(true),
            detail: ip.to_string(),
        });
        vec![ip]
    } else {
        let port = checks::parse_target(target).map(|(_, p)| p).unwrap_or(443);
        let name = format!("{lookup_host}:{port}");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let addrs: Vec<IpAddr> = name
                .to_socket_addrs()
                .map(|it| it.map(|a| a.ip()).collect())
                .unwrap_or_default();
            let _ = tx.send(addrs);
        });
        match rx.recv_timeout(Duration::from_secs(2)) {
            Ok(a) if !a.is_empty() => {
                stages.push(TraceStage {
                    stage: "addr".into(),
                    ok: Some(true),
                    detail: a
                        .iter()
                        .take(3)
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                });
                a
            }
            _ => {
                stages.push(TraceStage {
                    stage: "addr".into(),
                    ok: Some(false),
                    detail: "did not resolve".into(),
                });
                vec![]
            }
        }
    };
    report.resolved_ips = resolved.iter().take(3).map(ToString::to_string).collect();

    // Stage 4: Kernel route / interface match (prefers non-dump RTM_GETROUTE on Linux).
    let resolved_route = resolved.first().and_then(|ip| {
        #[cfg(target_os = "linux")]
        if let Ok(Some(rt)) = crate::driver::netlink::route_get(*ip) {
            return Some(rt);
        }
        route_lookup(&snap.network.routes, *ip).cloned()
    });
    if let Some(rt) = resolved_route {
        report.route_device = Some(rt.device.clone());
        report.route_gateway = rt.gateway.clone();
        let gw = rt
            .gateway
            .as_deref()
            .map(|g| format!(" via {g}"))
            .unwrap_or_default();
        stages.push(TraceStage {
            stage: "route".into(),
            ok: Some(true),
            detail: format!("{} -> {}{gw} (metric {})", rt.dst, rt.device, rt.metric),
        });
    } else if let Some(dev) = &snap.network.default_device {
        report.route_device = Some(dev.clone());
        report.route_gateway = snap.network.default_gateway.clone();
        stages.push(TraceStage {
            stage: "route".into(),
            ok: Some(true),
            detail: format!("default -> {dev}"),
        });
    }

    // Stage 5: Captive portal check flag.
    if let Some(lan) = &snap.network.lan
        && let PortalState::Captive { portal_host } = &lan.portal
    {
        stages.push(TraceStage {
            stage: "portal".into(),
            ok: Some(false),
            detail: format!("captive portal active ({portal_host})"),
        });
    }

    // Stage 6: Verdict & probe.
    match matched {
        Route::Outside { profile, note } => {
            report.exit_code = 0;
            report.summary = format!("{} does not go through {profile}: {note}", report.host);
        }
        Route::Through { profiles, zone } => {
            let views: Vec<_> = profiles.iter().filter_map(|n| snap.profile(n)).collect();
            let chosen = views
                .iter()
                .find(|v| v.phase == Phase::Held)
                .or_else(|| views.iter().find(|v| v.default))
                .or_else(|| views.first());
            if let Some(p) = chosen {
                if p.phase == Phase::Held {
                    crate::daemon::run_checks(d, &p.name);
                }
                let updated = d
                    .lock()
                    .m
                    .snap
                    .profile(&p.name)
                    .cloned()
                    .unwrap_or_else(|| (*p).clone());
                let offline = !snap.network.online && snap.network.seen_online;
                let (text, code) = crate::cli::verdict(&report.host, &updated, offline, now());
                report.exit_code = code;
                report.summary = format!(
                    "{} needs {} (zone {zone}). {text}",
                    report.host,
                    profiles.join(" or ")
                );
                if let Some(ch) = &updated.checks {
                    let own = ch.probes.iter().find(|pr| {
                        checks::parse_target(&pr.target)
                            .is_ok_and(|(h, _)| h.eq_ignore_ascii_case(&report.host))
                    });
                    if let Some(pr) = own {
                        report.probe_ok = Some(pr.ok);
                        report.probe_ms = pr.ok.then_some(pr.ms);
                        stages.push(TraceStage {
                            stage: "probe".into(),
                            ok: Some(pr.ok),
                            detail: if pr.ok {
                                format!(
                                    "{} ms via {}",
                                    pr.ms,
                                    pr.via.as_deref().unwrap_or(&ch.device)
                                )
                            } else {
                                pr.error.clone().unwrap_or_else(|| "no answer".into())
                            },
                        });
                    }
                }
            } else {
                report.exit_code = 1;
                report.summary = format!(
                    "{} needs {} (zone {zone}); the daemon does not know it (yet).",
                    report.host,
                    profiles.join(" or ")
                );
            }
        }
        Route::Unknown => {
            if report.portal {
                report.exit_code = crate::cli::VPN_DOWN;
                report.summary = format!(
                    "{} is blocked behind a captive portal. Local network is the problem, not the service.",
                    report.host
                );
            } else if snap.network.seen_online && !snap.network.online {
                report.exit_code = crate::cli::VPN_DOWN;
                report.summary = format!(
                    "{} cannot be reached: this machine has no default route.",
                    report.host
                );
            } else if peer_blocked {
                let profiles = match &peer_match {
                    Some(Route::Through { profiles, .. }) => profiles.join(" or "),
                    _ => "VPN".into(),
                };
                report.exit_code = crate::cli::VPN_DOWN;
                report.summary = format!(
                    "{} ({lookup_host}) points at a zone needing {profiles}, which is not connected.",
                    report.host
                );
            } else if let Some(p) = peer {
                let port = checks::parse_target(target).map(|(_, p)| p).unwrap_or(22);
                let target_str = if lookup_host.contains(':') {
                    format!("[{lookup_host}]:{port}")
                } else {
                    format!("{lookup_host}:{port}")
                };
                let pr = checks::probe(&target_str, Duration::from_secs(2));
                report.probe_ok = Some(pr.ok);
                report.probe_ms = pr.ok.then_some(pr.ms);
                let opt_off = !pr.ok && p.optional;
                stages.push(TraceStage {
                    stage: "probe".into(),
                    ok: if opt_off { None } else { Some(pr.ok) },
                    detail: if pr.ok {
                        format!("{} ms via {}", pr.ms, pr.via.as_deref().unwrap_or("lan"))
                    } else {
                        pr.error.clone().unwrap_or_else(|| "no answer".into())
                    },
                });
                report.exit_code = if pr.ok || opt_off {
                    0
                } else {
                    crate::cli::VPN_DOWN
                };
                report.summary = if pr.ok {
                    format!(
                        "{} ({lookup_host}) answered in {} ms over {}.",
                        report.host,
                        pr.ms,
                        pr.via.as_deref().unwrap_or("lan")
                    )
                } else if opt_off {
                    format!(
                        "{} ({lookup_host}) is offline (optional peer): {}.",
                        report.host,
                        pr.error.as_deref().unwrap_or("unreachable")
                    )
                } else {
                    format!(
                        "{} ({lookup_host}) did not answer: {}.",
                        report.host,
                        pr.error.as_deref().unwrap_or("unreachable")
                    )
                };
            } else {
                report.exit_code = 0;
                report.summary = format!(
                    "{} is not under any profile's zones, so Tablet has nothing to say about it.",
                    report.host
                );
            }
        }
    }

    report.stages = stages;
    report
}
