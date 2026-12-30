//! Unified network state model and pure parsers shared across daemon, CLI,
//! and drawer: links, routes, resolver scopes, Wi-Fi networks, captive portal
//! responses, and `rtnetlink` message decoding.

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LinkKind {
    Ethernet,
    Wifi,
    Vpn,
    #[serde(rename = "wireguard")]
    WireGuard,
    Bridge,
    Loopback,
    #[default]
    Other,
}

impl LinkKind {
    pub fn label(self) -> &'static str {
        match self {
            LinkKind::Ethernet => "ethernet",
            LinkKind::Wifi => "wi-fi",
            LinkKind::Vpn => "vpn",
            LinkKind::WireGuard => "wireguard",
            LinkKind::Bridge => "bridge",
            LinkKind::Loopback => "loopback",
            LinkKind::Other => "link",
        }
    }

    pub fn is_tunnel(self) -> bool {
        matches!(self, LinkKind::Vpn | LinkKind::WireGuard)
    }

    pub fn is_physical(self) -> bool {
        matches!(self, LinkKind::Ethernet | LinkKind::Wifi)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OperState {
    Up,
    Down,
    LowerLayerDown,
    Dormant,
    #[default]
    Unknown,
}

impl OperState {
    pub fn as_str(self) -> &'static str {
        match self {
            OperState::Up => "up",
            OperState::Down => "down",
            OperState::LowerLayerDown => "lowerlayerdown",
            OperState::Dormant => "dormant",
            OperState::Unknown => "unknown",
        }
    }

    pub fn parse_sysfs(s: &str) -> OperState {
        match s.trim().to_ascii_lowercase().as_str() {
            "up" => OperState::Up,
            "down" => OperState::Down,
            "lowerlayerdown" => OperState::LowerLayerDown,
            "dormant" => OperState::Dormant,
            _ => OperState::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct LinkCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    pub rx_dropped_per_min: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct LinkView {
    pub ifindex: i32,
    pub name: String,
    pub kind: LinkKind,
    pub oper: OperState,
    pub admin_up: bool,
    pub carrier: bool,
    pub addrs: Vec<String>,
    pub mtu: u32,
    pub speed_mbps: Option<u32>,
    pub max_speed_mbps: Option<u32>,
    pub duplex: Option<String>,
    pub driver: Option<String>,
    pub default_route: bool,
    pub metric: Option<u32>,
    pub managed_by: String,
    pub counters: LinkCounters,
    pub degraded_speed: bool,
}

impl LinkView {
    /// First non-link-local IPv4 or IPv6 address with prefix length.
    pub fn primary_addr(&self) -> Option<&str> {
        self.addrs
            .iter()
            .map(String::as_str)
            .find(|a| !a.starts_with("fe80:") && !a.starts_with("127.") && *a != "::1/128")
            .or_else(|| self.addrs.first().map(String::as_str))
    }

    /// Formatted negotiated speed (`2.5 Gb/s`, `1 Gb/s`, `100 Mb/s`).
    pub fn speed_label(&self) -> Option<String> {
        let mbps = self.speed_mbps?;
        if mbps == 0 {
            return None;
        }
        if mbps >= 1000 && mbps.is_multiple_of(1000) {
            Some(format!("{} Gb/s", mbps / 1000))
        } else if mbps >= 1000 {
            Some(format!("{:.1} Gb/s", mbps as f64 / 1000.0))
        } else {
            Some(format!("{mbps} Mb/s"))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct RouteEntry {
    pub dst: String,
    pub gateway: Option<String>,
    pub device: String,
    pub metric: u32,
    pub table: u32,
    pub scope: String,
    pub is_v6: bool,
}

impl RouteEntry {
    pub fn is_default(&self) -> bool {
        matches!(self.dst.as_str(), "0.0.0.0/0" | "::/0")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ResolverLink {
    pub ifindex: i32,
    pub device: String,
    pub servers: Vec<String>,
    pub domains: Vec<String>,
    pub default_route: bool,
    pub llmnr: Option<String>,
    pub mdns: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct ResolverSummary {
    pub mode: String,
    pub llmnr_global: Option<String>,
    pub mdns_global: Option<String>,
    pub fallback_servers: Vec<String>,
    pub links: Vec<ResolverLink>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WifiSecurity {
    Open,
    /// Enhanced Open: encrypted, and nobody asks for a passphrase.
    Owe,
    Wpa2,
    Wpa3,
    Enterprise,
    #[default]
    Unknown,
}

impl WifiSecurity {
    pub fn label(self) -> &'static str {
        match self {
            WifiSecurity::Open => "OPEN",
            WifiSecurity::Owe => "OWE",
            WifiSecurity::Wpa2 => "WPA2",
            WifiSecurity::Wpa3 => "WPA3",
            WifiSecurity::Enterprise => "802.1X",
            WifiSecurity::Unknown => "SECURED",
        }
    }

    /// As a `wifi_connect` request spells it.
    pub fn slug(self) -> &'static str {
        match self {
            WifiSecurity::Wpa3 => "wpa3",
            WifiSecurity::Open => "open",
            WifiSecurity::Owe => "owe",
            WifiSecurity::Enterprise => "enterprise",
            WifiSecurity::Wpa2 | WifiSecurity::Unknown => "wpa2",
        }
    }

    pub fn parse_slug(s: &str) -> WifiSecurity {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => WifiSecurity::Open,
            "owe" => WifiSecurity::Owe,
            "wpa3" | "sae" => WifiSecurity::Wpa3,
            "enterprise" | "8021x" | "802.1x" => WifiSecurity::Enterprise,
            _ => WifiSecurity::Wpa2,
        }
    }

    /// Joining it takes a passphrase.
    pub fn asks(self) -> bool {
        matches!(
            self,
            WifiSecurity::Wpa2 | WifiSecurity::Wpa3 | WifiSecurity::Unknown
        )
    }

    /// From NetworkManager's `Flags`, `WpaFlags` and `RsnFlags` of an access
    /// point (`NM80211ApFlags`, `NM80211ApSecurityFlags`).
    pub fn from_nm(flags: i64, wpa: i64, rsn: i64) -> WifiSecurity {
        const PRIVACY: i64 = 0x1;
        const PSK: i64 = 0x100;
        const EAP: i64 = 0x200 | 0x2000;
        const SAE: i64 = 0x400;
        const OWE: i64 = 0x800;
        let any = wpa | rsn;
        if any & PSK != 0 {
            // With SAE beside it too: what every card can join.
            WifiSecurity::Wpa2
        } else if rsn & SAE != 0 {
            WifiSecurity::Wpa3
        } else if any & EAP != 0 {
            WifiSecurity::Enterprise
        } else if rsn & OWE != 0 {
            WifiSecurity::Owe
        } else if flags & PRIVACY == 0 {
            // Also the open half of an Enhanced Open pair.
            WifiSecurity::Open
        } else {
            WifiSecurity::Wpa2
        }
    }

    pub fn parse_iwd(s: &str) -> WifiSecurity {
        match s.trim().to_ascii_lowercase().as_str() {
            "open" => WifiSecurity::Open,
            "psk" | "wep" => WifiSecurity::Wpa2,
            "sae" => WifiSecurity::Wpa3,
            "8021x" => WifiSecurity::Enterprise,
            _ => WifiSecurity::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct WifiNetwork {
    pub id: String,
    pub ssid: String,
    pub band: String,
    pub freq_mhz: u32,
    pub rssi_dbm: i32,
    pub security: WifiSecurity,
    pub connected: bool,
    pub saved: bool,
    pub auto_connect: bool,
    pub hidden: bool,
    pub portal: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct WifiState {
    /// `iwd`, `networkmanager`, or `none`.
    pub backend: String,
    pub device: Option<String>,
    pub powered: bool,
    pub scanning: bool,
    pub rfkill_blocked: bool,
    pub active_ssid: Option<String>,
    pub active_rssi: Option<i32>,
    pub active_band: Option<String>,
    pub active_freq_mhz: Option<u32>,
    pub active_rate_mbps: Option<u32>,
    pub networks: Vec<WifiNetwork>,
    /// When NetworkManager last finished a scan, by its own clock.
    #[serde(skip)]
    pub last_scan: Option<i64>,
}

/// Captive portal detection outcome. Never stores full redirect URLs or
/// query parameters; the daemon keeps the raw URL privately for `OpenPortal`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PortalState {
    #[default]
    Clear,
    Suspected,
    Captive {
        portal_host: String,
    },
}

impl PortalState {
    pub fn is_captive(&self) -> bool {
        matches!(self, PortalState::Captive { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct LanCheck {
    pub at: f64,
    pub probes: Vec<crate::checks::Probe>,
    pub portal: PortalState,
    pub portal_ms: Option<u64>,
    pub dns_ms: Option<u64>,
    pub dns_ok: Option<bool>,
}

impl LanCheck {
    pub fn failed(&self) -> usize {
        self.probes.iter().filter(|p| !p.ok && !p.optional).count()
    }

    pub fn optional_offline(&self) -> usize {
        self.probes.iter().filter(|p| !p.ok && p.optional).count()
    }

    pub fn ok_count(&self) -> usize {
        self.probes.iter().filter(|p| p.ok).count()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct NetworkSnapshot {
    /// Active link backend: `networkd+iwd`, `networkd`, `networkmanager`,
    /// `netlink`, or empty on non-Linux hosts.
    pub backend: String,
    pub online: bool,
    pub seen_online: bool,
    pub default_device: Option<String>,
    pub default_gateway: Option<String>,
    pub links: Vec<LinkView>,
    pub routes: Vec<RouteEntry>,
    pub resolver: ResolverSummary,
    pub wifi: WifiState,
    pub lan: Option<LanCheck>,
    pub portal_page: bool,
    pub egress_configured: bool,
    pub udev_dns_hook: bool,
}

impl NetworkSnapshot {
    /// This machine has no way out besides its tunnels. Not said before
    /// anybody looked.
    pub fn offline(&self) -> bool {
        !self.online && (self.seen_online || !self.backend.is_empty())
    }

    pub fn default_link(&self) -> Option<&LinkView> {
        let name = self.default_device.as_deref()?;
        self.links.iter().find(|l| l.name == name)
    }

    pub fn degraded_link(&self) -> Option<&LinkView> {
        self.links
            .iter()
            .find(|l| l.kind == LinkKind::Ethernet && l.carrier && l.degraded_speed)
    }

    /// A required LAN probe failed, or the portal check got an answer that
    /// is neither "all clear" nor a sign-in page.
    pub fn has_lan_failure(&self) -> bool {
        self.lan
            .as_ref()
            .is_some_and(|l| l.failed() > 0 || l.portal == PortalState::Suspected)
    }

    pub fn is_captive(&self) -> bool {
        self.lan.as_ref().is_some_and(|l| l.portal.is_captive())
    }
}

/// Convert Wi-Fi channel frequency in MHz to band label.
pub fn band_from_freq(freq_mhz: u32) -> &'static str {
    match freq_mhz {
        2400..=2500 => "2.4 GHz",
        5000..=5900 => "5 GHz",
        5925..=7125 => "6 GHz",
        _ => "",
    }
}

/// Map Wi-Fi RSSI in dBm to a clamped 0..=100 percentage.
pub fn rssi_to_pct(rssi_dbm: i32) -> u8 {
    let clamped = rssi_dbm.clamp(-90, -40);
    (((clamped + 90) * 100) / 50) as u8
}

/// Classify a Linux network interface into its high-level [`LinkKind`].
pub fn classify_link(
    name: &str,
    arphrd: u16,
    devtype: Option<&str>,
    is_wireless: bool,
) -> LinkKind {
    // ARPHRD_LOOPBACK = 772, ARPHRD_NONE = 65534
    if name == "lo" || arphrd == 772 {
        return LinkKind::Loopback;
    }
    if let Some(dt) = devtype.map(|s| s.trim().to_ascii_lowercase()) {
        match dt.as_str() {
            "wlan" => return LinkKind::Wifi,
            "bridge" => return LinkKind::Bridge,
            "wireguard" => return LinkKind::WireGuard,
            _ => {}
        }
    }
    if is_wireless || name.starts_with("wl") {
        return LinkKind::Wifi;
    }
    if name.starts_with("wg") {
        return LinkKind::WireGuard;
    }
    if name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("ovpn")
        || name.starts_with("tailscale")
        || name.starts_with("ppp")
        || arphrd == 65534
    {
        return LinkKind::Vpn;
    }
    if name.starts_with("br")
        || name.starts_with("docker")
        || name.starts_with("virbr")
        || name.starts_with("veth")
        || name.starts_with("cni")
    {
        return LinkKind::Bridge;
    }
    if arphrd == 1 && (name.starts_with("en") || name.starts_with("eth") || name.starts_with("usb"))
    {
        return LinkKind::Ethernet;
    }
    LinkKind::Other
}

/// Result of parsing a raw HTTP captive-portal check response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalCheckResult {
    pub state: PortalState,
    /// Full redirect URL for daemon-private `OpenPortal`; never serialized.
    pub url: Option<String>,
}

/// Interpret an HTTP/1.x response from a captive portal probe endpoint,
/// which was asked for at `asked`.
pub fn parse_http_portal(response: &str, asked: &str) -> PortalCheckResult {
    let mut lines = response.lines();
    let Some(status_line) = lines.next() else {
        return PortalCheckResult {
            state: PortalState::Suspected,
            url: None,
        };
    };
    let code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    if code == 204 {
        return PortalCheckResult {
            state: PortalState::Clear,
            url: None,
        };
    }
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        let location = lines
            .take_while(|l| !l.trim().is_empty())
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("location")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_default();
        let whole = location.starts_with("http://") || location.starts_with("https://");
        let portal_host = whole
            .then(|| crate::route::host_of(&location))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "captive portal".into());
        let url = if whole {
            Some(location)
        } else if location.starts_with("//") {
            Some(format!("http:{location}"))
        } else if location.starts_with('/') {
            // A page of the portal's, which answers for the host asked.
            let rest = asked.strip_prefix("http://").unwrap_or(asked);
            let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
            (!host.is_empty()).then(|| format!("http://{host}{location}"))
        } else {
            None
        };
        return PortalCheckResult {
            state: PortalState::Captive { portal_host },
            url,
        };
    }
    if code == 511 {
        // "Network Authentication Required": the answer has the sign-in.
        return PortalCheckResult {
            state: PortalState::Captive {
                portal_host: "captive portal".into(),
            },
            url: Some(asked.to_string()),
        };
    }
    if code == 200 {
        // An unexpected 200 on a /204 endpoint is usually an intercepted page.
        return PortalCheckResult {
            state: PortalState::Suspected,
            url: None,
        };
    }
    PortalCheckResult {
        state: PortalState::Suspected,
        url: None,
    }
}

/// Parse a CIDR string (`192.0.2.0/24` or `2001:db8::/32`) into `(IpAddr, prefix_len)`.
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip_s, prefix_s) = s.trim().split_once('/')?;
    let ip: IpAddr = ip_s.parse().ok()?;
    let prefix: u8 = prefix_s.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some((ip, prefix))
}

fn ip_matches_prefix(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 32 {
                return false;
            }
            let mask = u32::MAX.checked_shl((32 - prefix) as u32).unwrap_or(0);
            (u32::from(a) & mask) == (u32::from(b) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            if prefix == 0 {
                return true;
            }
            if prefix > 128 {
                return false;
            }
            let mask = u128::MAX.checked_shl((128 - prefix) as u32).unwrap_or(0);
            (u128::from(a) & mask) == (u128::from(b) & mask)
        }
        _ => false,
    }
}

/// Longest-prefix route match from the kernel FIB snapshot, tie-broken by lowest metric.
pub fn route_lookup(routes: &[RouteEntry], dst: IpAddr) -> Option<&RouteEntry> {
    routes
        .iter()
        .filter_map(|r| {
            let (net, prefix) = parse_cidr(&r.dst)?;
            ip_matches_prefix(dst, net, prefix).then_some((prefix, r))
        })
        .max_by(|(pa, ra), (pb, rb)| pa.cmp(pb).then_with(|| rb.metric.cmp(&ra.metric)))
        .map(|(_, r)| r)
}

/// Match `host` against `systemd-resolved` link domains using longest-label match,
/// falling back to the default-route link when no specific domain matches.
pub fn dns_scope_for_host<'a>(
    resolver: &'a ResolverSummary,
    host: &str,
) -> Option<(&'a ResolverLink, String)> {
    let host = crate::route::host_of(host);
    let mut best: Option<(usize, &'a ResolverLink, String)> = None;
    for link in &resolver.links {
        if link.servers.is_empty() {
            continue;
        }
        for d in &link.domains {
            let bare = d
                .trim_start_matches('~')
                .trim_matches('.')
                .to_ascii_lowercase();
            let labels = if bare.is_empty() {
                if d.starts_with('~') { 0 } else { continue }
            } else if crate::route::under(&host, &bare) {
                bare.split('.').count()
            } else {
                continue;
            };
            if best.as_ref().is_none_or(|(b, _, _)| labels > *b) {
                best = Some((labels, link, d.clone()));
            }
        }
    }
    if let Some((_, link, domain)) = best {
        return Some((link, domain));
    }
    resolver
        .links
        .iter()
        .find(|l| l.default_route && !l.servers.is_empty())
        .map(|l| (l, "default".to_string()))
}

// ---------------------------------------------------------------------------
// Pure binary rtnetlink parsers (bounds-checked, endian-safe, cross-platform)
// ---------------------------------------------------------------------------

const NLMSG_HDR_LEN: usize = 16;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_CARRIER: u16 = 33;
const IFLA_STATS64: u16 = 23;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_MULTIPATH: u16 = 9;
const RTA_TABLE: u16 = 15;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const RT_TABLE_MAIN: u32 = 254;

/// `RTNH_F_DEAD` and `RTNH_F_LINKDOWN`: the next hop's link is gone, or has
/// no carrier.
const NO_LINK: u32 = 1 | 16;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn read_u16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn read_u32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn read_i32(b: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_ne_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

/// Iterates valid netlink messages `(nlmsg_type, payload)`.
fn iter_nlmsg(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = vec![];
    let mut off = 0;
    while off + NLMSG_HDR_LEN <= buf.len() {
        let Some(len) = read_u32(buf, off).map(|n| n as usize) else {
            break;
        };
        let Some(kind) = read_u16(buf, off + 4) else {
            break;
        };
        if len < NLMSG_HDR_LEN || off + len > buf.len() {
            break;
        }
        if kind == NLMSG_DONE || kind == NLMSG_ERROR {
            if kind == NLMSG_DONE {
                break;
            }
            off += align4(len);
            continue;
        }
        out.push((kind, &buf[off + NLMSG_HDR_LEN..off + len]));
        let step = align4(len);
        if step == 0 {
            break;
        }
        off += step;
    }
    out
}

/// Iterates valid `rtattr` TLV attributes `(rta_type, value)`.
fn iter_rtattr(buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = vec![];
    let mut off = 0;
    while off + 4 <= buf.len() {
        let Some(len) = read_u16(buf, off).map(|n| n as usize) else {
            break;
        };
        let Some(kind) = read_u16(buf, off + 2) else {
            break;
        };
        if len < 4 || off + len > buf.len() {
            break;
        }
        // Mask NLA_F_NESTED (0x8000) and NLA_F_NET_BYTEORDER (0x4000).
        out.push((kind & 0x3fff, &buf[off + 4..off + len]));
        let step = align4(len);
        if step == 0 {
            break;
        }
        off += step;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlLink {
    pub ifindex: i32,
    pub name: String,
    pub arphrd: u16,
    pub flags: u32,
    pub mtu: u32,
    pub oper: OperState,
    pub admin_up: bool,
    pub carrier: bool,
    pub info_kind: Option<String>,
    /// All but `rx_dropped_per_min`.
    pub counters: LinkCounters,
}

/// `struct rtnl_link_stats64`, as far as it is shown.
fn counters(val: &[u8]) -> LinkCounters {
    let n = |i: usize| {
        val.get(i * 8..i * 8 + 8)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u64::from_ne_bytes)
    };
    LinkCounters {
        rx_packets: n(0),
        tx_packets: n(1),
        rx_bytes: n(2),
        tx_bytes: n(3),
        rx_errors: n(4),
        tx_errors: n(5),
        rx_dropped: n(6),
        tx_dropped: n(7),
        rx_dropped_per_min: 0,
    }
}

/// Decode `RTM_NEWLINK` messages from a raw `NETLINK_ROUTE` buffer.
pub fn parse_nl_links(buf: &[u8]) -> Vec<NlLink> {
    let mut out = vec![];
    for (kind, payload) in iter_nlmsg(buf) {
        if kind != RTM_NEWLINK || payload.len() < 16 {
            continue;
        }
        let Some(arphrd) = read_u16(payload, 2) else {
            continue;
        };
        let Some(ifindex) = read_i32(payload, 4) else {
            continue;
        };
        let Some(flags) = read_u32(payload, 8) else {
            continue;
        };
        let mut name = String::new();
        let mut mtu = 0u32;
        let mut oper = OperState::Unknown;
        let mut carrier = (flags & 0x40) != 0; // IFF_RUNNING fallback
        let mut info_kind = None;
        let mut stats = LinkCounters::default();
        for (attr, val) in iter_rtattr(&payload[16..]) {
            match attr {
                IFLA_IFNAME => name = cstr(val),
                IFLA_MTU if val.len() >= 4 => {
                    if let Some(m) = read_u32(val, 0) {
                        mtu = m;
                    }
                }
                IFLA_OPERSTATE if !val.is_empty() => {
                    oper = match val[0] {
                        2 => OperState::Down,
                        3 => OperState::LowerLayerDown,
                        5 => OperState::Dormant,
                        6 => OperState::Up,
                        _ => OperState::Unknown,
                    };
                }
                IFLA_CARRIER if !val.is_empty() => carrier = val[0] != 0,
                IFLA_STATS64 => stats = counters(val),
                IFLA_LINKINFO => {
                    for (sub, sval) in iter_rtattr(val) {
                        if sub == IFLA_INFO_KIND {
                            let k = cstr(sval);
                            if !k.is_empty() {
                                info_kind = Some(k);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if !name.is_empty() {
            out.push(NlLink {
                ifindex,
                name,
                arphrd,
                flags,
                admin_up: (flags & 0x1) != 0,
                mtu,
                oper,
                carrier,
                info_kind,
                counters: stats,
            });
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlAddr {
    pub ifindex: i32,
    pub ip: IpAddr,
    pub prefix_len: u8,
}

fn ip_from_slice(family: u8, b: &[u8]) -> Option<IpAddr> {
    match (family, b.len()) {
        (AF_INET, 4) => Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))),
        (AF_INET6, 16) => {
            let arr: [u8; 16] = b.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(arr)))
        }
        _ => None,
    }
}

/// Decode `RTM_NEWADDR` messages from a raw `NETLINK_ROUTE` buffer.
pub fn parse_nl_addrs(buf: &[u8]) -> Vec<NlAddr> {
    let mut out = vec![];
    for (kind, payload) in iter_nlmsg(buf) {
        if kind != RTM_NEWADDR || payload.len() < 8 {
            continue;
        }
        let family = payload[0];
        let prefix_len = payload[1];
        let Some(ifindex) = read_i32(payload, 4) else {
            continue;
        };
        let mut local = None;
        let mut addr = None;
        for (attr, val) in iter_rtattr(&payload[8..]) {
            match attr {
                IFA_LOCAL => local = ip_from_slice(family, val),
                IFA_ADDRESS => addr = ip_from_slice(family, val),
                _ => {}
            }
        }
        if let Some(ip) = local.or(addr) {
            out.push(NlAddr {
                ifindex,
                ip,
                prefix_len,
            });
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NlRoute {
    pub family: u8,
    pub dst_len: u8,
    pub scope: u8,
    pub table: u32,
    pub dst: Option<IpAddr>,
    pub gateway: Option<IpAddr>,
    pub oif: Option<i32>,
    pub metric: u32,
    /// Its link is gone or has no carrier: the kernel keeps the route, and
    /// nothing gets out by it.
    pub dead: bool,
}

/// Decode `RTM_NEWROUTE` messages from the main table (table 254 or 0).
pub fn parse_nl_routes(buf: &[u8]) -> Vec<NlRoute> {
    parse_nl_routes_inner(buf, true)
}

/// Decode `RTM_NEWROUTE` messages from any routing table (used for `RTM_GETROUTE`
/// replies, which may carry policy tables such as `wg-quick` fwmark tables).
pub fn parse_nl_routes_any_table(buf: &[u8]) -> Vec<NlRoute> {
    parse_nl_routes_inner(buf, false)
}

fn parse_nl_routes_inner(buf: &[u8], main_only: bool) -> Vec<NlRoute> {
    let mut out = vec![];
    for (kind, payload) in iter_nlmsg(buf) {
        if kind != RTM_NEWROUTE || payload.len() < 12 {
            continue;
        }
        let family = payload[0];
        if family != AF_INET && family != AF_INET6 {
            continue;
        }
        let dst_len = payload[1];
        let table_byte = payload[4];
        let scope = payload[6];
        let rtype = payload[7];
        // Keep only RTN_UNICAST (1).
        if rtype != 1 {
            continue;
        }
        let dead = |flags: u32| flags & NO_LINK != 0;
        let route_dead = dead(read_u32(payload, 8).unwrap_or(0));
        let mut table = table_byte as u32;
        let mut dst = None;
        let mut gateway = None;
        let mut oif = None;
        let mut metric = 0u32;
        let mut multipath: Vec<(i32, Option<IpAddr>, bool)> = vec![];
        for (attr, val) in iter_rtattr(&payload[12..]) {
            match attr {
                RTA_DST => dst = ip_from_slice(family, val),
                RTA_GATEWAY => gateway = ip_from_slice(family, val),
                RTA_OIF if val.len() >= 4 => oif = read_i32(val, 0),
                RTA_PRIORITY if val.len() >= 4 => {
                    if let Some(m) = read_u32(val, 0) {
                        metric = m;
                    }
                }
                RTA_MULTIPATH => {
                    let mut moff = 0usize;
                    while moff + 8 <= val.len() {
                        let Some(nh_len) = read_u16(val, moff).map(|n| n as usize) else {
                            break;
                        };
                        if nh_len < 8 || moff + nh_len > val.len() {
                            break;
                        }
                        let Some(nh_if) = read_i32(val, moff + 4) else {
                            break;
                        };
                        let mut nh_gw = None;
                        for (sub, sval) in iter_rtattr(&val[moff + 8..moff + nh_len]) {
                            if sub == RTA_GATEWAY {
                                nh_gw = ip_from_slice(family, sval);
                            }
                        }
                        multipath.push((nh_if, nh_gw, dead(val[moff + 2] as u32)));
                        let step = align4(nh_len);
                        if step == 0 {
                            break;
                        }
                        moff += step;
                    }
                }
                RTA_TABLE if val.len() >= 4 => {
                    if let Some(t) = read_u32(val, 0) {
                        table = t;
                    }
                }
                _ => {}
            }
        }
        if !main_only || table == RT_TABLE_MAIN || table == 0 {
            if oif.is_none() && !multipath.is_empty() {
                for (nh_if, nh_gw, nh_dead) in multipath {
                    out.push(NlRoute {
                        family,
                        dst_len,
                        scope,
                        table,
                        dst,
                        gateway: nh_gw.or(gateway),
                        oif: Some(nh_if),
                        metric,
                        dead: route_dead || nh_dead,
                    });
                }
            } else {
                out.push(NlRoute {
                    family,
                    dst_len,
                    scope,
                    table,
                    dst,
                    gateway,
                    oif,
                    metric,
                    dead: route_dead,
                });
            }
        }
    }
    out
}

pub fn route_scope_name(scope: u8) -> &'static str {
    match scope {
        0 => "global",
        253 => "link",
        254 => "host",
        _ => "other",
    }
}

pub fn format_route_dst(r: &NlRoute) -> String {
    match (r.family, r.dst) {
        (_, Some(ip)) => format!("{ip}/{}", r.dst_len),
        (AF_INET6, None) => format!("::/{}", r.dst_len),
        _ => format!("0.0.0.0/{}", r.dst_len),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nlmsg(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        let len = (NLMSG_HDR_LEN + payload.len()) as u32;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes()); // flags
        out.extend_from_slice(&1u32.to_ne_bytes()); // seq
        out.extend_from_slice(&0u32.to_ne_bytes()); // pid
        out.extend_from_slice(payload);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    fn push_rta(out: &mut Vec<u8>, kind: u16, val: &[u8]) {
        let len = (4 + val.len()) as u16;
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(val);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    #[test]
    fn netlink_link_addr_and_route_parsers_handle_valid_and_truncated_input() {
        // Build RTM_NEWLINK for eno1
        let mut p = vec![0u8; 16];
        p[2..4].copy_from_slice(&1u16.to_ne_bytes()); // ARPHRD_ETHER
        p[4..8].copy_from_slice(&2i32.to_ne_bytes()); // ifindex = 2
        p[8..12].copy_from_slice(&0x40u32.to_ne_bytes()); // IFF_RUNNING
        push_rta(&mut p, IFLA_IFNAME, b"eno1\0");
        push_rta(&mut p, IFLA_MTU, &1500u32.to_ne_bytes());
        push_rta(&mut p, IFLA_OPERSTATE, &[6u8]);
        push_rta(&mut p, IFLA_CARRIER, &[1u8]);
        let mut info = vec![];
        push_rta(&mut info, IFLA_INFO_KIND, b"wireguard\0");
        push_rta(&mut p, IFLA_LINKINFO | 0x8000, &info);
        let mut buf = vec![];
        push_nlmsg(&mut buf, RTM_NEWLINK, &p);
        let links = parse_nl_links(&buf);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].name, "eno1");
        assert_eq!(links[0].ifindex, 2);
        assert_eq!(links[0].mtu, 1500);
        assert_eq!(links[0].oper, OperState::Up);
        assert!(links[0].carrier);
        assert_eq!(links[0].info_kind.as_deref(), Some("wireguard"));

        // Truncated input must never panic
        assert!(parse_nl_links(&buf[..10]).is_empty());
        assert!(parse_nl_links(&buf[..buf.len() - 3]).is_empty());

        // Build RTM_NEWADDR for 192.0.2.55/24
        let mut a = vec![0u8; 8];
        a[0] = AF_INET;
        a[1] = 24;
        a[4..8].copy_from_slice(&2i32.to_ne_bytes());
        push_rta(&mut a, IFA_LOCAL, &[192, 0, 2, 55]);
        let mut abuf = vec![];
        push_nlmsg(&mut abuf, RTM_NEWADDR, &a);
        let addrs = parse_nl_addrs(&abuf);
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].ip, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55)));
        assert_eq!(addrs[0].prefix_len, 24);

        // Build RTM_NEWROUTE default via 192.0.2.1 dev 2 metric 100
        let mut r = vec![0u8; 12];
        r[0] = AF_INET;
        r[4] = RT_TABLE_MAIN as u8;
        r[7] = 1; // RTN_UNICAST
        push_rta(&mut r, RTA_GATEWAY, &[192, 0, 2, 1]);
        push_rta(&mut r, RTA_OIF, &2i32.to_ne_bytes());
        push_rta(&mut r, RTA_PRIORITY, &100u32.to_ne_bytes());
        let mut rbuf = vec![];
        push_nlmsg(&mut rbuf, RTM_NEWROUTE, &r);
        let routes = parse_nl_routes(&rbuf);
        assert_eq!(routes.len(), 1);
        assert_eq!(format_route_dst(&routes[0]), "0.0.0.0/0");
        assert_eq!(routes[0].metric, 100);
        assert_eq!(routes[0].oif, Some(2));
    }

    #[test]
    fn route_lookup_prefers_longest_prefix_then_lowest_metric() {
        let routes = vec![
            RouteEntry {
                dst: "0.0.0.0/0".into(),
                device: "eth0".into(),
                metric: 100,
                ..Default::default()
            },
            RouteEntry {
                dst: "0.0.0.0/0".into(),
                device: "wlan0".into(),
                metric: 600,
                ..Default::default()
            },
            RouteEntry {
                dst: "10.8.0.0/16".into(),
                device: "tun0".into(),
                metric: 50,
                ..Default::default()
            },
            RouteEntry {
                dst: "10.8.12.0/24".into(),
                device: "wg0".into(),
                metric: 200,
                ..Default::default()
            },
        ];
        assert_eq!(
            route_lookup(&routes, "198.51.100.7".parse().unwrap())
                .unwrap()
                .device,
            "eth0"
        );
        assert_eq!(
            route_lookup(&routes, "10.8.1.9".parse().unwrap())
                .unwrap()
                .device,
            "tun0"
        );
        assert_eq!(
            route_lookup(&routes, "10.8.12.4".parse().unwrap())
                .unwrap()
                .device,
            "wg0"
        );
    }

    #[test]
    fn dns_scope_matches_longest_domain_then_default() {
        let r = ResolverSummary {
            links: vec![
                ResolverLink {
                    device: "eth0".into(),
                    servers: vec!["192.0.2.1".into()],
                    default_route: true,
                    ..Default::default()
                },
                ResolverLink {
                    device: "tun0".into(),
                    servers: vec!["10.8.0.2".into()],
                    domains: vec!["~corp.example.com".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let (l, d) = dns_scope_for_host(&r, "git.corp.example.com").unwrap();
        assert_eq!(l.device, "tun0");
        assert_eq!(d, "~corp.example.com");
        let (l, d) = dns_scope_for_host(&r, "www.example.org").unwrap();
        assert_eq!(l.device, "eth0");
        assert_eq!(d, "default");
    }

    #[test]
    fn portal_http_parser_extracts_redirect_host_without_exposing_url_in_state() {
        let clear = parse_http_portal(
            "HTTP/1.1 204 No Content\r\n\r\n",
            "http://probe.example.com/204",
        );
        assert_eq!(clear.state, PortalState::Clear);
        assert!(clear.url.is_none());

        let cap = parse_http_portal(
            "HTTP/1.1 302 Found\r\nLocation: https://portal.wifi.example/login?tok=secret\r\n\r\n",
            "http://probe.example.com/204",
        );
        assert_eq!(
            cap.state,
            PortalState::Captive {
                portal_host: "portal.wifi.example".into()
            }
        );
        assert_eq!(
            cap.url.as_deref(),
            Some("https://portal.wifi.example/login?tok=secret")
        );
        assert!(
            !serde_json::to_string(&cap.state)
                .unwrap()
                .contains("secret")
        );

        assert_eq!(
            parse_http_portal(
                "HTTP/1.1 200 OK\r\n\r\n<html>login</html>",
                "http://probe.example.com/204"
            )
            .state,
            PortalState::Suspected
        );
    }

    /// `default via 192.0.2.1 dev eth0 linkdown`: a static address keeps its
    /// route when the cable is out.
    #[test]
    fn a_route_whose_link_has_no_carrier_is_known_as_one() {
        for (flags, dead) in [(0u32, false), (16, true), (1, true)] {
            let mut r = vec![0u8; 12];
            r[0] = AF_INET;
            r[4] = RT_TABLE_MAIN as u8;
            r[7] = 1;
            r[8..12].copy_from_slice(&flags.to_ne_bytes());
            push_rta(&mut r, RTA_GATEWAY, &[192, 0, 2, 1]);
            push_rta(&mut r, RTA_OIF, &2i32.to_ne_bytes());
            let mut buf = vec![];
            push_nlmsg(&mut buf, RTM_NEWROUTE, &r);
            assert_eq!(parse_nl_routes(&buf)[0].dead, dead, "{flags}");
        }
    }

    #[test]
    fn a_portal_s_own_page_can_be_opened() {
        let url = |answer: &str| {
            let r = parse_http_portal(answer, "http://probe.example.com:8080/204?x=1");
            assert!(r.state.is_captive(), "{answer}");
            r.url.unwrap_or_default()
        };
        assert_eq!(
            url("HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n"),
            "http://probe.example.com:8080/login"
        );
        assert_eq!(
            url("HTTP/1.1 302 Found\r\nLocation: //portal.example.com/in\r\n\r\n"),
            "http://portal.example.com/in"
        );
        assert_eq!(
            url("HTTP/1.1 302 Found\r\nLocation: javascript:x()\r\n\r\n"),
            ""
        );
        assert_eq!(
            url("HTTP/1.1 511 Network Authentication Required\r\n\r\n"),
            "http://probe.example.com:8080/204?x=1"
        );
    }

    /// (`Flags`, `WpaFlags`, `RsnFlags`) as NetworkManager gives them. Only
    /// PSK and SAE ask for a passphrase.
    #[test]
    fn networkmanager_s_security_flags() {
        for (flags, wpa, rsn, sec) in [
            (0, 0, 0, WifiSecurity::Open),
            (1, 0, 0x188, WifiSecurity::Wpa2),
            (1, 0x144, 0, WifiSecurity::Wpa2),
            (1, 0, 0x588, WifiSecurity::Wpa2),
            (1, 0, 0x488, WifiSecurity::Wpa3),
            (1, 0, 0x288, WifiSecurity::Enterprise),
            (1, 0, 0x2088, WifiSecurity::Enterprise),
            (0, 0, 0x888, WifiSecurity::Owe),
            (0, 0, 0x1000, WifiSecurity::Open),
        ] {
            assert_eq!(WifiSecurity::from_nm(flags, wpa, rsn), sec, "{rsn:#x}");
        }
    }

    #[test]
    fn band_rssi_and_link_classification() {
        assert_eq!(band_from_freq(2437), "2.4 GHz");
        assert_eq!(band_from_freq(5180), "5 GHz");
        assert_eq!(band_from_freq(6135), "6 GHz");
        assert_eq!(rssi_to_pct(-40), 100);
        assert_eq!(rssi_to_pct(-95), 0);
        assert_eq!(rssi_to_pct(-65), 50);
        assert_eq!(classify_link("eno1", 1, None, false), LinkKind::Ethernet);
        assert_eq!(
            classify_link("wlp8s0", 1, Some("wlan"), true),
            LinkKind::Wifi
        );
        assert_eq!(classify_link("tun0", 65534, None, false), LinkKind::Vpn);
        assert_eq!(
            classify_link("wg0", 65534, Some("wireguard"), false),
            LinkKind::WireGuard
        );
        assert_eq!(
            classify_link("docker0", 1, Some("bridge"), false),
            LinkKind::Bridge
        );
    }

    #[test]
    fn parses_multipath_default_routes() {
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET; // family
        payload[4] = RT_TABLE_MAIN as u8;
        payload[7] = 1; // RTN_UNICAST
        let mut mp = vec![];
        for (ifindex, gw) in [(2i32, [192u8, 0, 2, 1]), (3i32, [192u8, 0, 2, 2])] {
            let mut nh = vec![0u8; 8];
            let mut attr = vec![];
            push_rta(&mut attr, RTA_GATEWAY, &gw);
            let total = (8 + attr.len()) as u16;
            nh[0..2].copy_from_slice(&total.to_ne_bytes());
            nh[4..8].copy_from_slice(&ifindex.to_ne_bytes());
            nh.extend_from_slice(&attr);
            while !nh.len().is_multiple_of(4) {
                nh.push(0);
            }
            mp.extend_from_slice(&nh);
        }
        push_rta(&mut payload, RTA_MULTIPATH, &mp);
        let mut buf = vec![];
        push_nlmsg(&mut buf, RTM_NEWROUTE, &payload);
        let routes = parse_nl_routes(&buf);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].oif, Some(2));
        assert_eq!(routes[0].gateway, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(routes[1].oif, Some(3));
        assert_eq!(routes[1].gateway, Some("192.0.2.2".parse().unwrap()));
    }

    #[test]
    fn route_get_parser_keeps_policy_table_routes() {
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET6;
        payload[4] = 0; // RT_TABLE_UNSPEC; real table ID in RTA_TABLE
        payload[7] = 1; // RTN_UNICAST
        push_rta(&mut payload, RTA_TABLE, &51820u32.to_ne_bytes());
        push_rta(&mut payload, RTA_OIF, &7i32.to_ne_bytes());
        let mut buf = vec![];
        push_nlmsg(&mut buf, RTM_NEWROUTE, &payload);
        assert!(parse_nl_routes(&buf).is_empty());
        let any = parse_nl_routes_any_table(&buf);
        assert_eq!(any.len(), 1);
        assert_eq!(any[0].table, 51820);
        assert_eq!(any[0].oif, Some(7));
    }
}
