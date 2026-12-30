//! Raw `NETLINK_ROUTE` snapshots, multicast watcher (120 ms debounce), sysfs
//! PHY/counters/rfkill enrichment, and `SIOCETHTOOL` max-speed detection.

use anyhow::{Result, anyhow};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tablet_core::network::{
    LinkCounters, LinkKind, LinkView, NlAddr, NlLink, NlRoute, RouteEntry, classify_link,
    format_route_dst, parse_nl_addrs, parse_nl_links, parse_nl_routes, route_scope_name,
};

const RTM_GETLINK: u16 = 18;
const RTM_GETADDR: u16 = 22;
const RTM_GETROUTE: u16 = 26;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_DONE: u16 = 3;
const NLMSG_ERROR: u16 = 2;

const RTMGRP_LINK: u32 = 1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

const SIOCETHTOOL: libc::c_ulong = 0x8946;
const ETHTOOL_GSET: u32 = 0x0000_0001;
const ETHTOOL_GLINKSETTINGS: u32 = 0x0000_004c;

#[repr(C)]
struct NlMsgHdr {
    len: u32,
    kind: u16,
    flags: u16,
    seq: u32,
    pid: u32,
}

#[repr(C)]
struct RtGenMsg {
    hdr: NlMsgHdr,
    family: u8,
    pad: [u8; 3],
}

fn open_netlink(groups: u32) -> Result<OwnedFd> {
    // SAFETY: standard Linux socket syscall with CLOEXEC.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(anyhow!(
            "cannot open NETLINK_ROUTE socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: raw is a newly created valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_groups = groups;
    // SAFETY: addr is initialized and owned for the duration of bind.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&addr as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(anyhow!(
            "cannot bind NETLINK_ROUTE socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    // Bound blocking reads so shutdown/reload never stalls indefinitely.
    let tv = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    // SAFETY: tv matches SO_RCVTIMEO option layout.
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Ok(fd)
}

fn dump_request(fd: &OwnedFd, msg_type: u16, family: u8, seq: u32) -> Result<Vec<u8>> {
    let req = RtGenMsg {
        hdr: NlMsgHdr {
            len: std::mem::size_of::<RtGenMsg>() as u32,
            kind: msg_type,
            flags: NLM_F_REQUEST | NLM_F_DUMP,
            seq,
            pid: 0,
        },
        family,
        pad: [0; 3],
    };
    let req_bytes = unsafe {
        std::slice::from_raw_parts(
            (&req as *const RtGenMsg).cast::<u8>(),
            std::mem::size_of::<RtGenMsg>(),
        )
    };
    let sent = unsafe {
        libc::send(
            fd.as_raw_fd(),
            req_bytes.as_ptr().cast(),
            req_bytes.len(),
            0,
        )
    };
    if sent < 0 {
        return Err(anyhow!(
            "netlink send failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut all = Vec::with_capacity(16 * 1024);
    let mut buf = vec![0u8; 32 * 1024];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(anyhow!("netlink recv failed: {err}"));
        }
        if n == 0 {
            break;
        }
        let chunk = &buf[..n as usize];
        all.extend_from_slice(chunk);
        // Stop once NLMSG_DONE or NLMSG_ERROR arrives for this dump.
        let mut off = 0usize;
        let mut done = false;
        while off + 16 <= chunk.len() {
            let len = u32::from_ne_bytes(chunk[off..off + 4].try_into().unwrap()) as usize;
            let kind = u16::from_ne_bytes(chunk[off + 4..off + 6].try_into().unwrap());
            if len < 16 || off + len > chunk.len() {
                done = true;
                break;
            }
            if kind == NLMSG_DONE {
                done = true;
                break;
            }
            if kind == NLMSG_ERROR && off + 20 <= chunk.len() {
                let code = i32::from_ne_bytes(chunk[off + 16..off + 20].try_into().unwrap());
                if code != 0 {
                    return Err(anyhow!("netlink error {code}"));
                }
                done = true;
                break;
            }
            off += (len + 3) & !3;
        }
        if done {
            break;
        }
    }
    Ok(all)
}

#[derive(Default)]
struct DropHistory {
    samples: HashMap<String, VecDeque<(Instant, u64)>>,
}

impl DropHistory {
    fn per_min(&mut self, iface: &str, rx_dropped: u64, now: Instant) -> u64 {
        let q = self.samples.entry(iface.to_string()).or_default();
        q.push_back((now, rx_dropped));
        while let Some((t, _)) = q.front() {
            if now.duration_since(*t) > Duration::from_secs(60) && q.len() > 2 {
                q.pop_front();
            } else {
                break;
            }
        }
        if let (Some((t0, v0)), Some((t1, v1))) = (q.front(), q.back()) {
            let elapsed = t1.duration_since(*t0).as_secs_f64();
            if elapsed >= 5.0 && v1 >= v0 {
                return (((v1 - v0) as f64) * 60.0 / elapsed).round() as u64;
            }
        }
        0
    }
}

/// Stateful sampler that tracks 60-second `rx_dropped` delta rates across snapshots.
#[derive(Clone, Default)]
pub struct NetlinkSampler {
    drops: Arc<Mutex<DropHistory>>,
}

pub struct RawNetState {
    pub links: Vec<LinkView>,
    pub routes: Vec<RouteEntry>,
    pub online: bool,
    pub default_device: Option<String>,
    pub default_gateway: Option<String>,
    pub rfkill_wifi_blocked: bool,
}

impl NetlinkSampler {
    pub fn snapshot(&self, tunnels: &[&str]) -> Result<RawNetState> {
        let fd = open_netlink(0)?;
        let nl_links: Vec<NlLink> =
            parse_nl_links(&dump_request(&fd, RTM_GETLINK, libc::AF_UNSPEC as u8, 1)?);
        let nl_addrs: Vec<NlAddr> =
            parse_nl_addrs(&dump_request(&fd, RTM_GETADDR, libc::AF_UNSPEC as u8, 2)?);
        let mut nl_routes: Vec<NlRoute> =
            parse_nl_routes(&dump_request(&fd, RTM_GETROUTE, libc::AF_INET as u8, 3)?);
        let v6 = dump_request(&fd, RTM_GETROUTE, libc::AF_INET6 as u8, 4)?;
        // A kernel without IPv6 answers with every family's routes instead.
        let v6 = parse_nl_routes(&v6).into_iter();
        nl_routes.extend(v6.filter(|r| r.family == libc::AF_INET6 as u8));

        let mut names_by_idx: BTreeMap<i32, String> = BTreeMap::new();
        for l in &nl_links {
            names_by_idx.insert(l.ifindex, l.name.clone());
        }

        let mut addrs_by_idx: BTreeMap<i32, Vec<String>> = BTreeMap::new();
        for a in nl_addrs {
            addrs_by_idx
                .entry(a.ifindex)
                .or_default()
                .push(format!("{}/{}", a.ip, a.prefix_len));
        }

        let mut routes: Vec<RouteEntry> = vec![];
        let mut ways_out: Vec<(bool, usize)> = vec![];
        // The link itself, of whatever kind: `kind` below needs sysfs, and
        // what is behind a tunnel is known without.
        let tunnel_like: std::collections::HashSet<&str> = nl_links
            .iter()
            .filter(|l| classify_link(&l.name, l.arphrd, l.info_kind.as_deref(), false).is_tunnel())
            .map(|l| l.name.as_str())
            .collect();
        for r in nl_routes {
            let Some(oif) = r.oif else { continue };
            let device = names_by_idx
                .get(&oif)
                .cloned()
                .unwrap_or_else(|| format!("if{oif}"));
            if r.dst_len == 0 && !r.dead && device != "lo" && !tunnels.contains(&device.as_str()) {
                ways_out.push((tunnel_like.contains(device.as_str()), routes.len()));
            }
            routes.push(RouteEntry {
                dst: format_route_dst(&r),
                gateway: r.gateway.map(|g| g.to_string()),
                device,
                metric: r.metric,
                table: r.table,
                scope: route_scope_name(r.scope).to_string(),
                is_v6: r.family == libc::AF_INET6 as u8,
            });
        }

        // The best default route that is not a tunnel's of ours. Another
        // tunnel's counts only when there is no other: it may be ours and not
        // known yet, or a modem's `ppp0`.
        let best_default = ways_out
            .iter()
            .map(|&(tunnel, i)| (tunnel, &routes[i]))
            .min_by_key(|(tunnel, r)| (*tunnel, r.is_v6, r.metric))
            .map(|(_, r)| r);
        let default_device = best_default.map(|r| r.device.clone());
        let default_gateway = best_default.and_then(|r| r.gateway.clone());
        let online = default_device.is_some();

        let now = Instant::now();
        let mut drops = self.drops.lock().unwrap_or_else(|e| e.into_inner());
        let live_names: std::collections::HashSet<&str> =
            nl_links.iter().map(|l| l.name.as_str()).collect();
        drops.samples.retain(|k, _| live_names.contains(k.as_str()));
        let mut links = Vec::with_capacity(nl_links.len());
        for l in nl_links {
            if l.name == "lo" {
                continue;
            }
            // Netlink said most of it. sysfs is read for what it did not, and
            // only of hardware: each file is a few system calls, and a host
            // full of containers has hundreds of links that are none.
            let base = Path::new("/sys/class/net").join(&l.name);
            let hardware = l.info_kind.is_none();
            let is_wireless =
                hardware && (base.join("wireless").exists() || base.join("phy80211").exists());
            let devtype = l.info_kind.clone().or_else(|| read_uevent_devtype(&base));
            let kind = classify_link(&l.name, l.arphrd, devtype.as_deref(), is_wireless);
            let carrier = l.carrier;
            let speed_mbps = if kind == LinkKind::Ethernet && carrier {
                read_i32_file(&base.join("speed"))
                    .filter(|&v| v > 0 && v < 1_000_000)
                    .map(|v| v as u32)
            } else {
                None
            };
            let max_speed_mbps = if kind == LinkKind::Ethernet {
                ethtool_max_speed(&l.name)
            } else {
                None
            };
            let duplex = if kind == LinkKind::Ethernet && carrier {
                read_trim(&base.join("duplex")).filter(|s| s != "unknown")
            } else {
                None
            };
            let driver = if hardware {
                read_driver_name(&base)
            } else {
                None
            };
            let counters = LinkCounters {
                rx_dropped_per_min: drops.per_min(&l.name, l.counters.rx_dropped, now),
                ..l.counters
            };
            let metric = routes
                .iter()
                .filter(|r| r.device == l.name && r.is_default())
                .map(|r| r.metric)
                .min();
            let default_route = default_device.as_deref() == Some(l.name.as_str());
            let degraded_speed =
                matches!((speed_mbps, max_speed_mbps), (Some(s), Some(m)) if s < m);
            let addrs = addrs_by_idx.remove(&l.ifindex).unwrap_or_default();
            links.push(LinkView {
                ifindex: l.ifindex,
                name: l.name,
                kind,
                oper: l.oper,
                admin_up: (l.flags & 0x1) != 0,
                carrier,
                addrs,
                mtu: l.mtu,
                speed_mbps,
                max_speed_mbps,
                duplex,
                driver,
                default_route,
                metric,
                managed_by: String::new(),
                counters,
                degraded_speed,
            });
        }
        // Sort physical links first (Ethernet, Wi-Fi), then tunnels, then bridges/other.
        links.sort_by_key(|l| {
            (
                match l.kind {
                    LinkKind::Ethernet => 0,
                    LinkKind::Wifi => 1,
                    LinkKind::Vpn => 2,
                    LinkKind::WireGuard => 3,
                    LinkKind::Bridge => 4,
                    LinkKind::Loopback => 6,
                    LinkKind::Other => 5,
                },
                l.name.clone(),
            )
        });
        Ok(RawNetState {
            links,
            routes,
            online,
            default_device,
            default_gateway,
            rfkill_wifi_blocked: rfkill_wifi_blocked(),
        })
    }
}

/// Spawns a background `NETLINK_ROUTE` multicast watcher thread calling `on_change`
/// after a 120 ms debounce window so link flaps coalesce into one snapshot.
pub fn spawn_watcher(on_change: Arc<dyn Fn() + Send + Sync>) {
    let _ = std::thread::Builder::new()
        .name("netlink-watch".into())
        .spawn(move || {
            let groups = RTMGRP_LINK
                | RTMGRP_IPV4_IFADDR
                | RTMGRP_IPV6_IFADDR
                | RTMGRP_IPV4_ROUTE
                | RTMGRP_IPV6_ROUTE;
            loop {
                let Ok(fd) = open_netlink(groups) else {
                    std::thread::sleep(Duration::from_secs(5));
                    continue;
                };
                // What changed before the socket was there, since the first
                // snapshot too, came to nobody.
                on_change();
                let mut buf = vec![0u8; 32 * 1024];
                let mut dirty_at: Option<Instant> = None;
                let mut first_dirty_at: Option<Instant> = None;
                loop {
                    let wait_ms = match (dirty_at, first_dirty_at) {
                        (Some(t), Some(first)) => {
                            let quiet = Duration::from_millis(120).saturating_sub(t.elapsed());
                            let cap = Duration::from_millis(400).saturating_sub(first.elapsed());
                            quiet.min(cap).as_millis() as i32
                        }
                        // Nothing changed: sleep until something does.
                        _ => -1,
                    };
                    let mut pfd = libc::pollfd {
                        fd: fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let pr = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
                    if pr < 0 {
                        if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }
                    if pr == 0 {
                        if dirty_at.take().is_some() {
                            first_dirty_at = None;
                            on_change();
                        }
                        continue;
                    }
                    let n = unsafe {
                        libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                    };
                    if n <= 0 {
                        if n < 0 {
                            let kind = std::io::Error::last_os_error().kind();
                            if kind == ErrorKind::Interrupted || kind == ErrorKind::WouldBlock {
                                continue;
                            }
                        }
                        // ENOBUFS or socket error: break to reopen; catch-up runs after rebinding.
                        break;
                    }
                    let now = Instant::now();
                    if first_dirty_at.is_none() {
                        first_dirty_at = Some(now);
                    }
                    dirty_at = Some(now);
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        });
}

fn read_trim(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_i32_file(path: &Path) -> Option<i32> {
    read_trim(path)?.parse::<i32>().ok()
}

fn read_uevent_devtype(base: &Path) -> Option<String> {
    let text = std::fs::read_to_string(base.join("uevent")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("DEVTYPE=").map(str::to_string))
}

fn read_driver_name(base: &Path) -> Option<String> {
    let target = std::fs::read_link(base.join("device/driver")).ok()?;
    target.file_name().map(|n| n.to_string_lossy().into_owned())
}

fn rfkill_wifi_blocked() -> bool {
    let Ok(entries) = std::fs::read_dir("/sys/class/rfkill") else {
        return false;
    };
    for e in entries.flatten() {
        let p = e.path();
        if read_trim(&p.join("type")).as_deref() == Some("wlan") {
            let soft = read_trim(&p.join("soft")).as_deref() == Some("1");
            let hard = read_trim(&p.join("hard")).as_deref() == Some("1");
            if soft || hard {
                return true;
            }
        }
    }
    false
}

/// Query max advertised Ethernet speed via `SIOCETHTOOL` (`ETHTOOL_GLINKSETTINGS`,
/// falling back to legacy `ETHTOOL_GSET`). Returns `None` if unsupported.
fn ethtool_max_speed(iface: &str) -> Option<u32> {
    if iface.is_empty() || iface.len() >= libc::IFNAMSIZ || iface.contains('\0') {
        return None;
    }
    // SAFETY: AF_INET/SOCK_DGRAM socket used solely for read-only SIOCETHTOOL ioctl.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return None;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    ethtool_glinksettings(&fd, iface).or_else(|| ethtool_gset(&fd, iface))
}

#[repr(C)]
struct EthtoolLinkSettingsReq {
    cmd: u32,
    speed: u32,
    duplex: u8,
    port: u8,
    phy_address: u8,
    autoneg: u8,
    mdio_support: u8,
    eth_tp_mdix: u8,
    eth_tp_mdix_ctrl: u8,
    link_mode_masks_nwords: i8,
    transceiver: u8,
    master_slave_cfg: u8,
    master_slave_state: u8,
    rate_matching: u8,
    reserved: [u32; 7],
    // Enough room for up to 4 u32 words per mask (supported, advertising, lp_advertising).
    link_mode_masks: [u32; 12],
}

#[repr(C)]
struct IfReqEthtool {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_data: *mut libc::c_void,
    // Match kernel `struct ifreq` size (40 bytes on 64-bit Linux).
    _pad: [u8; 16],
}

fn fill_ifr_name(iface: &str) -> [u8; libc::IFNAMSIZ] {
    let mut name = [0u8; libc::IFNAMSIZ];
    let bytes = iface.as_bytes();
    let n = bytes.len().min(libc::IFNAMSIZ - 1);
    name[..n].copy_from_slice(&bytes[..n]);
    name
}

fn ethtool_glinksettings(fd: &OwnedFd, iface: &str) -> Option<u32> {
    let mut req: EthtoolLinkSettingsReq = unsafe { std::mem::zeroed() };
    req.cmd = ETHTOOL_GLINKSETTINGS;
    let mut ifr = IfReqEthtool {
        ifr_name: fill_ifr_name(iface),
        ifr_data: (&mut req as *mut EthtoolLinkSettingsReq).cast(),
        _pad: [0; 16],
    };
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL, &mut ifr) };
    if rc < 0 {
        return None;
    }
    if req.link_mode_masks_nwords >= 0 {
        return None;
    }
    let nwords = (-(req.link_mode_masks_nwords as i32)).clamp(0, 4) as usize;
    if nwords == 0 {
        return None;
    }
    req.link_mode_masks_nwords = nwords as i8;
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL, &mut ifr) };
    if rc < 0 {
        return None;
    }
    if 3 * nwords > req.link_mode_masks.len() {
        return None;
    }
    // What both ends advertise: a 2.5G NIC on a 1G switch, or one told to
    // stay at 1G, is not slow.
    let mut common = [0u32; 4];
    let mut any = false;
    for (i, slot) in common[..nwords].iter_mut().enumerate() {
        let m = req.link_mode_masks[nwords + i] & req.link_mode_masks[2 * nwords + i];
        *slot = m;
        any |= m != 0;
    }
    if !any {
        return None;
    }
    Some(max_speed_from_supported_words(&common[..nwords])).filter(|&s| s > 0)
}

#[repr(C)]
struct EthtoolCmd {
    cmd: u32,
    supported: u32,
    advertising: u32,
    speed: u16,
    duplex: u8,
    port: u8,
    phy_address: u8,
    transceiver: u8,
    autoneg: u8,
    mdio_support: u8,
    maxtxpkt: u32,
    maxrxpkt: u32,
    speed_hi: u16,
    eth_tp_mdix: u8,
    eth_tp_mdix_ctrl: u8,
    lp_advertising: u32,
    reserved: [u32; 2],
}

fn ethtool_gset(fd: &OwnedFd, iface: &str) -> Option<u32> {
    let mut req: EthtoolCmd = unsafe { std::mem::zeroed() };
    req.cmd = ETHTOOL_GSET;
    let mut ifr = IfReqEthtool {
        ifr_name: fill_ifr_name(iface),
        ifr_data: (&mut req as *mut EthtoolCmd).cast(),
        _pad: [0; 16],
    };
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), SIOCETHTOOL, &mut ifr) };
    if rc < 0 {
        return None;
    }
    let common = req.advertising & req.lp_advertising;
    if common == 0 {
        return None;
    }
    Some(max_speed_from_supported_words(&[common])).filter(|&s| s > 0)
}

/// Ask the kernel FIB (honoring policy rules such as `wg-quick` fwmark tables)
/// for the actual route used to reach `dst`.
pub fn route_get(dst: std::net::IpAddr) -> Result<Option<RouteEntry>> {
    let fd = open_netlink(0)?;
    let (family, dst_len, dst_bytes): (u8, u8, Vec<u8>) = match dst {
        std::net::IpAddr::V4(v4) => (libc::AF_INET as u8, 32, v4.octets().to_vec()),
        std::net::IpAddr::V6(v6) => (libc::AF_INET6 as u8, 128, v6.octets().to_vec()),
    };
    let rta_len = (4 + dst_bytes.len()) as u16;
    let rta_padded = ((rta_len as usize) + 3) & !3;
    let total_len = 16 + 12 + rta_padded;
    let mut msg = vec![0u8; total_len];
    msg[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_REQUEST.to_ne_bytes());
    msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
    msg[16] = family;
    msg[17] = dst_len;
    msg[28..30].copy_from_slice(&rta_len.to_ne_bytes());
    msg[30..32].copy_from_slice(&1u16.to_ne_bytes()); // RTA_DST
    msg[32..32 + dst_bytes.len()].copy_from_slice(&dst_bytes);
    let sent = unsafe { libc::send(fd.as_raw_fd(), msg.as_ptr().cast(), msg.len(), 0) };
    if sent < 0 {
        return Err(anyhow!(
            "netlink route get send failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut buf = vec![0u8; 8192];
    let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n <= 0 {
        return Ok(None);
    }
    let routes = tablet_core::network::parse_nl_routes_any_table(&buf[..n as usize]);
    let Some(r) = routes.into_iter().next() else {
        return Ok(None);
    };
    let Some(oif) = r.oif else {
        return Ok(None);
    };
    let device = ifname_from_index(oif).unwrap_or_else(|| format!("if{oif}"));
    Ok(Some(RouteEntry {
        dst: format_route_dst(&r),
        gateway: r.gateway.map(|g| g.to_string()),
        device,
        metric: r.metric,
        table: r.table,
        scope: route_scope_name(r.scope).to_string(),
        is_v6: r.family == libc::AF_INET6 as u8,
    }))
}

fn ifname_from_index(index: i32) -> Option<String> {
    if index <= 0 {
        return None;
    }
    let mut buf = [0u8; libc::IFNAMSIZ];
    // SAFETY: `buf` is IFNAMSIZ bytes, and kernel writes a NUL-terminated string.
    let ptr = unsafe { libc::if_indextoname(index as u32, buf.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// Extract max supported Mbps from Linux `ETHTOOL_LINK_MODE_*_BIT` bitmask words.
fn max_speed_from_supported_words(words: &[u32]) -> u32 {
    let has = |bit: usize| {
        words
            .get(bit / 32)
            .is_some_and(|w| (*w & (1u32 << (bit % 32))) != 0)
    };
    let mut max = 0u32;
    for &(bit, mbps) in &[
        (0, 10),      // 10baseT_Half
        (1, 10),      // 10baseT_Full
        (2, 100),     // 100baseT_Half
        (3, 100),     // 100baseT_Full
        (4, 1000),    // 1000baseT_Half
        (5, 1000),    // 1000baseT_Full
        (12, 10000),  // 10000baseT_Full
        (15, 2500),   // 2500baseX_Full
        (17, 1000),   // 1000baseKX_Full
        (18, 10000),  // 10000baseKX4_Full
        (19, 10000),  // 10000baseKR_Full
        (21, 20000),  // 20000baseMLD2_Full
        (22, 20000),  // 20000baseKR2_Full
        (23, 40000),  // 40000baseKR4_Full
        (24, 40000),  // 40000baseCR4_Full
        (25, 40000),  // 40000baseSR4_Full
        (26, 40000),  // 40000baseLR4_Full
        (27, 56000),  // 56000baseKR4_Full
        (28, 56000),  // 56000baseCR4_Full
        (29, 56000),  // 56000baseSR4_Full
        (30, 56000),  // 56000baseLR4_Full
        (31, 25000),  // 25000baseCR_Full
        (32, 25000),  // 25000baseKR_Full
        (33, 25000),  // 25000baseSR_Full
        (34, 50000),  // 50000baseCR2_Full
        (35, 50000),  // 50000baseKR2_Full
        (36, 100000), // 100000baseKR4_Full
        (37, 100000), // 100000baseSR4_Full
        (38, 100000), // 100000baseCR4_Full
        (39, 100000), // 100000baseLR4_ER4_Full
        (40, 50000),  // 50000baseSR2_Full
        (41, 1000),   // 1000baseX_Full
        (42, 10000),  // 10000baseCR_Full
        (43, 10000),  // 10000baseSR_Full
        (44, 10000),  // 10000baseLR_Full
        (45, 10000),  // 10000baseLRM_Full
        (46, 10000),  // 10000baseER_Full
        (47, 2500),   // 2500baseT_Full
        (48, 5000),   // 5000baseT_Full
    ] {
        if has(bit) && mbps > max {
            max = mbps;
        }
    }
    max
}
