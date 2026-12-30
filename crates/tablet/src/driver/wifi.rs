//! Multi-backend Wi-Fi driver supporting `net.connman.iwd` (for
//! `systemd-networkd` setups) and `org.freedesktop.NetworkManager`
//! (for laptops). Passphrases are held in memory for the D-Bus handshake and
//! never logged or persisted by Tablet.

use super::dbus;
use anyhow::{Result, anyhow};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tablet_core::network::{WifiNetwork, WifiSecurity, WifiState, band_from_freq};
use tablet_core::openvpn::{Props, Value};
use tablet_core::protocol::SecretString;
use zbus::{Connection, OwnedObjectPath, OwnedVariant, interface};

pub const IWD_BUS: &str = "net.connman.iwd";
pub const NM_BUS: &str = "org.freedesktop.NetworkManager";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WifiBackend {
    Iwd,
    NetworkManager,
    None,
}

impl WifiBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            WifiBackend::Iwd => "iwd",
            WifiBackend::NetworkManager => "networkmanager",
            WifiBackend::None => "none",
        }
    }
}

/// Detect the active Wi-Fi backend without D-Bus-activating inactive services.
pub fn detect(conn: &Connection, pref: &str) -> WifiBackend {
    match pref {
        "networkmanager" => {
            if dbus::has_owner(conn, NM_BUS) {
                WifiBackend::NetworkManager
            } else {
                WifiBackend::None
            }
        }
        "networkd" => {
            if dbus::has_owner(conn, IWD_BUS) {
                WifiBackend::Iwd
            } else {
                WifiBackend::None
            }
        }
        "netlink" => WifiBackend::None,
        _ => {
            if dbus::has_owner(conn, IWD_BUS) {
                WifiBackend::Iwd
            } else if dbus::has_owner(conn, NM_BUS) {
                WifiBackend::NetworkManager
            } else {
                WifiBackend::None
            }
        }
    }
}

/// Reads current Wi-Fi radio state and scanned networks. `None` when the
/// backend runs and does not answer.
pub fn read(
    conn: &Connection,
    pref: &str,
    rfkill_blocked: bool,
    nm: &mut NmKnown,
) -> Option<WifiState> {
    let backend = detect(conn, pref);
    let mut state = match backend {
        WifiBackend::Iwd => iwd_read(conn)
            .inspect_err(|e| log!("tablet: iwd read: {e:#}"))
            .ok()?,
        WifiBackend::NetworkManager => nm_read(conn, nm)
            .inspect_err(|e| log!("tablet: NetworkManager read: {e:#}"))
            .ok()?,
        WifiBackend::None => WifiState {
            backend: "none".into(),
            ..Default::default()
        },
    };
    state.rfkill_blocked = rfkill_blocked;
    // By name where the signal is the same, or they change places each time.
    state.networks.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then(b.rssi_dbm.cmp(&a.rssi_dbm))
            .then_with(|| a.ssid.cmp(&b.ssid))
            .then(a.security.slug().cmp(b.security.slug()))
    });
    Some(state)
}

pub fn set_power(conn: &Connection, pref: &str, enabled: bool) -> Result<()> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_set_power(conn, enabled),
        WifiBackend::NetworkManager => nm_set_power(conn, enabled),
        WifiBackend::None => Err(anyhow!(
            "no Wi-Fi backend running (install iwd or NetworkManager)"
        )),
    }
}

/// Starts a scan. Returns when the one before it ended, where the backend
/// says so (NetworkManager's `LastScan`).
pub fn scan(conn: &Connection, pref: &str) -> Result<Option<i64>> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_scan(conn).map(|()| None),
        WifiBackend::NetworkManager => nm_scan(conn),
        WifiBackend::None => Err(anyhow!("no Wi-Fi backend running")),
    }
}

pub fn connect(
    conn: &Connection,
    pref: &str,
    ssid: &str,
    passphrase: Option<SecretString>,
    security: Option<&str>,
    hidden: bool,
    auto_connect: bool,
) -> Result<()> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_connect(conn, ssid, passphrase, security, hidden, auto_connect),
        WifiBackend::NetworkManager => {
            let done = nm_connect(conn, ssid, passphrase, security, hidden, auto_connect);
            nm_changed();
            done
        }
        WifiBackend::None => Err(anyhow!("no Wi-Fi backend running")),
    }
}

pub fn disconnect(conn: &Connection, pref: &str) -> Result<()> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_disconnect(conn),
        WifiBackend::NetworkManager => nm_disconnect(conn),
        WifiBackend::None => Err(anyhow!("no Wi-Fi backend running")),
    }
}

pub fn forget(conn: &Connection, pref: &str, ssid: &str) -> Result<()> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_forget(conn, ssid),
        WifiBackend::NetworkManager => nm_forget(conn, ssid),
        WifiBackend::None => Err(anyhow!("no Wi-Fi backend running")),
    }
}

pub fn set_auto_connect(conn: &Connection, pref: &str, ssid: &str, enabled: bool) -> Result<()> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_set_auto_connect(conn, ssid, enabled),
        WifiBackend::NetworkManager => {
            let done = nm_set_auto_connect(conn, ssid, enabled);
            nm_changed();
            done
        }
        WifiBackend::None => Err(anyhow!("no Wi-Fi backend running")),
    }
}

// ---------------------------------------------------------------------------
// net.connman.iwd backend
// ---------------------------------------------------------------------------

type ManagedObjects = HashMap<OwnedObjectPath, HashMap<String, HashMap<String, OwnedVariant>>>;

fn iwd_objects(conn: &Connection) -> Result<ManagedObjects> {
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    let reply = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        "/",
        Some("org.freedesktop.DBus.ObjectManager"),
        "GetManagedObjects",
        &(),
    ))?;
    Ok(reply.body().deserialize()?)
}

/// Finds the first `net.connman.iwd.Device` operating in station mode, whether
/// or not `net.connman.iwd.Station` is currently attached (iwd removes `Station`
/// when `Powered` is `false`).
fn iwd_device(objs: &ManagedObjects) -> Option<(String, String, bool, bool, bool)> {
    objs.iter()
        .filter_map(|(path, ifaces)| {
            let dev_props = ifaces.get("net.connman.iwd.Device")?;
            let p = dbus::props(dev_props);
            let mode = p.get("Mode").and_then(Value::as_str).unwrap_or("station");
            if mode != "station" && !ifaces.contains_key("net.connman.iwd.Station") {
                return None;
            }
            let name = p.get("Name").and_then(Value::as_str).unwrap_or_default();
            let powered = p.get("Powered").and_then(Value::as_bool).unwrap_or(false);
            let has_station = ifaces.contains_key("net.connman.iwd.Station");
            let scanning = ifaces
                .get("net.connman.iwd.Station")
                .and_then(|st| dbus::props(st).get("Scanning").and_then(Value::as_bool))
                .unwrap_or(false);
            Some((
                path.to_string(),
                name.to_string(),
                powered,
                scanning,
                has_station,
            ))
        })
        .min_by(|a, b| a.0.cmp(&b.0))
}

fn iwd_read(conn: &Connection) -> Result<WifiState> {
    let objs = iwd_objects(conn)?;
    let mut state = WifiState {
        backend: "iwd".into(),
        ..Default::default()
    };
    // By the saved network's own path: a twin that shares its name is not
    // saved with it.
    let known: HashMap<&str, bool> = objs
        .iter()
        .filter_map(|(path, ifaces)| {
            let p = dbus::props(ifaces.get("net.connman.iwd.KnownNetwork")?);
            let auto = p.get("AutoConnect").and_then(Value::as_bool);
            Some((path.as_str(), auto.unwrap_or(true)))
        })
        .collect();
    if let Some((station_path, dev, powered, scanning, has_station)) = iwd_device(&objs) {
        state.device = Some(dev);
        state.powered = powered;
        state.scanning = scanning;
        if has_station
            && let Ok(owner) = dbus::owner(conn, IWD_BUS)
            && let Some(owner) = owner
            && let Ok(reply) = zbus::block_on(conn.call_method(
                Some(owner.as_str()),
                station_path.as_str(),
                Some("net.connman.iwd.Station"),
                "GetOrderedNetworks",
                &(),
            ))
            && let Ok(ordered) = reply.body().deserialize::<Vec<(OwnedObjectPath, i16)>>()
        {
            for (net_path, strength) in ordered {
                let Some(net_props) = objs
                    .get(&net_path)
                    .and_then(|i| i.get("net.connman.iwd.Network"))
                else {
                    continue;
                };
                let p = dbus::props(net_props);
                let ssid = p
                    .get("Name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let sec = p
                    .get("Type")
                    .and_then(Value::as_str)
                    .map(WifiSecurity::parse_iwd)
                    .unwrap_or(WifiSecurity::Unknown);
                let connected = p.get("Connected").and_then(Value::as_bool).unwrap_or(false);
                // iwd reports signal strength in 100ths of a dBm (-4900 => -49 dBm).
                let rssi_dbm = (strength / 100) as i32;
                let saved = p
                    .get("KnownNetwork")
                    .and_then(Value::as_str)
                    .and_then(|k| known.get(k).copied());
                if connected {
                    state.active_ssid = Some(ssid.clone());
                    state.active_rssi = Some(rssi_dbm);
                }
                state.networks.push(WifiNetwork {
                    id: net_path.to_string(),
                    ssid,
                    band: String::new(),
                    freq_mhz: 0,
                    rssi_dbm,
                    security: sec,
                    connected,
                    saved: saved.is_some(),
                    auto_connect: saved.unwrap_or(false),
                    hidden: false,
                    portal: false,
                });
            }
        }
        // Enrich active network with frequency/band/rate via StationDiagnostic when available.
        if let Ok(Some(owner)) = dbus::owner(conn, IWD_BUS)
            && let Ok(reply) = zbus::block_on(conn.call_method(
                Some(owner.as_str()),
                station_path.as_str(),
                Some("net.connman.iwd.StationDiagnostic"),
                "GetDiagnostics",
                &(),
            ))
            && let Ok(map) = reply.body().deserialize::<HashMap<String, OwnedVariant>>()
        {
            let p = dbus::props(&map);
            if let Some(freq) = p.get("Frequency").and_then(Value::as_i64).map(|x| x as u32) {
                let band = band_from_freq(freq).to_string();
                state.active_freq_mhz = Some(freq);
                state.active_band = (!band.is_empty()).then_some(band.clone());
                if let Some(active) = state.networks.iter_mut().find(|n| n.connected) {
                    active.freq_mhz = freq;
                    active.band = band;
                }
            }
            if let Some(rx_rate) = p.get("RxBitrate").and_then(Value::as_i64) {
                // iwd reports bitrate in 100 kbit/s units.
                state.active_rate_mbps = Some((rx_rate / 10) as u32);
            }
        }
    }
    Ok(state)
}

fn iwd_set_power(conn: &Connection, enabled: bool) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    let (dev_path, _, _, _, _) =
        iwd_device(&objs).ok_or_else(|| anyhow!("no Wi-Fi device found in iwd"))?;
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        dev_path.as_str(),
        Some(dbus::PROPERTIES),
        "Set",
        &(
            "net.connman.iwd.Device",
            "Powered",
            zbus::Variant::from(enabled),
        ),
    ))?;
    Ok(())
}

fn iwd_scan(conn: &Connection) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    let (station_path, _, _, _, has_station) =
        iwd_device(&objs).ok_or_else(|| anyhow!("no Wi-Fi device found in iwd"))?;
    if !has_station {
        return Err(anyhow!("Wi-Fi radio is powered off"));
    }
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        station_path.as_str(),
        Some("net.connman.iwd.Station"),
        "Scan",
        &(),
    ))?;
    Ok(())
}

struct EphemeralAgent {
    owner: String,
    passphrase: Arc<Mutex<Option<SecretString>>>,
}

#[interface(name = "net.connman.iwd.Agent")]
impl EphemeralAgent {
    fn release(&self) {}

    fn request_passphrase(
        &self,
        _network: OwnedObjectPath,
        #[zbus(header)] hdr: zbus::message::Header<'_>,
    ) -> zbus::fdo::Result<String> {
        if hdr.sender().map(|s| s.as_str()) != Some(self.owner.as_str()) {
            return Err(zbus::fdo::Error::AccessDenied("unexpected caller".into()));
        }
        let secret = self
            .passphrase
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| zbus::fdo::Error::Failed("passphrase required".into()))?;
        Ok(secret.as_str().to_string())
    }

    fn cancel(&self, _reason: String) {}
}

/// The network in range that is called `ssid`. Two may share the name, an
/// open twin beside yours: it is the one with the `security` asked for, else
/// the one you are on, one that is saved, and an open one last.
fn iwd_network(
    objs: &ManagedObjects,
    ssid: &str,
    security: Option<&str>,
) -> Option<(OwnedObjectPath, WifiSecurity, bool)> {
    objs.iter()
        .filter_map(|(path, ifaces)| {
            let p = dbus::props(ifaces.get("net.connman.iwd.Network")?);
            if p.get("Name").and_then(Value::as_str) != Some(ssid) {
                return None;
            }
            let sec = p
                .get("Type")
                .and_then(Value::as_str)
                .map_or(WifiSecurity::Unknown, WifiSecurity::parse_iwd);
            let on = p.get("Connected").and_then(Value::as_bool) == Some(true);
            Some((path, sec, on, p.contains_key("KnownNetwork")))
        })
        .filter(|(_, sec, _, _)| {
            security.is_none_or(|s| WifiSecurity::parse_slug(s).slug() == sec.slug())
        })
        .min_by_key(|(path, sec, on, saved)| {
            (!on, !saved, *sec == WifiSecurity::Open, path.to_string())
        })
        .map(|(path, sec, _, saved)| (path.clone(), sec, saved))
}

/// Every network called `ssid` that iwd has saved.
fn iwd_saved(objs: &ManagedObjects, ssid: &str) -> Result<Vec<OwnedObjectPath>> {
    let paths: Vec<_> = objs
        .iter()
        .filter(|(_, ifaces)| {
            ifaces
                .get("net.connman.iwd.KnownNetwork")
                .is_some_and(|kn| dbus::props(kn).get("Name").and_then(Value::as_str) == Some(ssid))
        })
        .map(|(path, _)| path.clone())
        .collect();
    if paths.is_empty() {
        return Err(anyhow!("network `{ssid}` is not saved"));
    }
    Ok(paths)
}

fn iwd_connect(
    conn: &Connection,
    ssid: &str,
    passphrase: Option<SecretString>,
    security: Option<&str>,
    hidden: bool,
    auto_connect: bool,
) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    let (station_path, _, _, _, has_station) =
        iwd_device(&objs).ok_or_else(|| anyhow!("no Wi-Fi device found in iwd"))?;
    if !has_station {
        return Err(anyhow!("Wi-Fi radio is powered off"));
    }
    let net_path = if hidden {
        None
    } else {
        Some(
            iwd_network(&objs, ssid, security)
                .ok_or_else(|| anyhow!("network `{ssid}` not in scan results"))?,
        )
    };
    let is_enterprise = matches!(net_path, Some((_, WifiSecurity::Enterprise, _)));
    let is_known = matches!(net_path, Some((_, _, true)));
    if is_enterprise && !is_known {
        return Err(anyhow!(
            "802.1X Enterprise Wi-Fi requires backend profile configuration"
        ));
    }
    let effective_passphrase = if is_enterprise && is_known {
        None
    } else {
        passphrase
    };
    let secret = Arc::new(Mutex::new(effective_passphrase));
    let agent_path = "/org/lamproom/tablet/iwd_agent";
    let has_agent = secret.lock().unwrap_or_else(|e| e.into_inner()).is_some();

    let call_res: Result<()> = zbus::block_on(async {
        if has_agent {
            conn.object_server()
                .at(
                    agent_path,
                    EphemeralAgent {
                        owner: owner.clone(),
                        passphrase: Arc::clone(&secret),
                    },
                )
                .await
                .map_err(|e| anyhow!("cannot mount iwd agent: {e}"))?;
            if let Err(e) = conn
                .call_method(
                    Some(owner.as_str()),
                    "/net/connman/iwd",
                    Some("net.connman.iwd.AgentManager"),
                    "RegisterAgent",
                    &(zbus::ObjectPath::try_from(agent_path).unwrap(),),
                )
                .await
            {
                let _ = conn
                    .object_server()
                    .remove::<EphemeralAgent, _>(agent_path)
                    .await;
                return Err(anyhow!("cannot register iwd agent: {e}"));
            }
        }
        let outcome: Result<()> = match &net_path {
            None => conn
                .call_method(
                    Some(owner.as_str()),
                    station_path.as_str(),
                    Some("net.connman.iwd.Station"),
                    "ConnectHiddenNetwork",
                    &(ssid,),
                )
                .await
                .map(|_| ())
                .map_err(|e| anyhow!("{e}")),
            Some((p, _, _)) => conn
                .call_method(
                    Some(owner.as_str()),
                    p.as_str(),
                    Some("net.connman.iwd.Network"),
                    "Connect",
                    &(),
                )
                .await
                .map(|_| ())
                .map_err(|e| anyhow!("{e}")),
        };
        if has_agent {
            let _ = conn
                .call_method(
                    Some(owner.as_str()),
                    "/net/connman/iwd",
                    Some("net.connman.iwd.AgentManager"),
                    "UnregisterAgent",
                    &(zbus::ObjectPath::try_from(agent_path).unwrap(),),
                )
                .await;
            let _ = conn
                .object_server()
                .remove::<EphemeralAgent, _>(agent_path)
                .await;
        }
        outcome
    });
    // Drop any unconsumed passphrase (`SecretString::drop` zeroes it).
    drop(secret.lock().unwrap_or_else(|e| e.into_inner()).take());
    call_res.map_err(|e| anyhow!("iwd connect failed: {e}"))?;
    if !auto_connect {
        iwd_set_auto_connect(conn, ssid, false)
            .map_err(|e| anyhow!("joined {ssid}, but it still joins it by itself: {e:#}"))?;
    }
    Ok(())
}

fn iwd_disconnect(conn: &Connection) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    let (station_path, _, _, _, has_station) =
        iwd_device(&objs).ok_or_else(|| anyhow!("no Wi-Fi device found in iwd"))?;
    if !has_station {
        return Err(anyhow!("Wi-Fi radio is powered off"));
    }
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        station_path.as_str(),
        Some("net.connman.iwd.Station"),
        "Disconnect",
        &(),
    ))?;
    Ok(())
}

fn iwd_forget(conn: &Connection, ssid: &str) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    for path in iwd_saved(&objs, ssid)? {
        zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            path.as_str(),
            Some("net.connman.iwd.KnownNetwork"),
            "Forget",
            &(),
        ))?;
    }
    Ok(())
}

fn iwd_set_auto_connect(conn: &Connection, ssid: &str, enabled: bool) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    for path in iwd_saved(&objs, ssid)? {
        zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            path.as_str(),
            Some(dbus::PROPERTIES),
            "Set",
            &(
                "net.connman.iwd.KnownNetwork",
                "AutoConnect",
                zbus::Variant::from(enabled),
            ),
        ))?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager backend (laptops)
// ---------------------------------------------------------------------------

const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE_TYPE_WIFI: i64 = 2;

const NM_CONNECTION: &str = "org.freedesktop.NetworkManager.Settings.Connection";
const NM_DEVICE: &str = "org.freedesktop.NetworkManager.Device";
const NM_WIRELESS: &str = "org.freedesktop.NetworkManager.Device.Wireless";
const NM_AP: &str = "org.freedesktop.NetworkManager.AccessPoint";

/// What a profile says of its network: the name, whether it joins by itself,
/// what joining takes, and the one interface it is for, if it names one.
type Profile = (String, bool, WifiSecurity, Option<String>);

/// The saved networks: by name, each profile, whether it joins by itself and
/// what it is for.
type Saved = HashMap<String, Vec<(OwnedObjectPath, bool, WifiSecurity)>>;

/// The one of a name's `profiles` that joins a network with this security.
fn nm_fitting(
    profiles: &[(OwnedObjectPath, bool, WifiSecurity)],
    on_air: WifiSecurity,
) -> Option<&(OwnedObjectPath, bool, WifiSecurity)> {
    profiles.iter().find(|(_, _, of)| match of {
        // Enhanced Open may have an open half.
        WifiSecurity::Owe => matches!(on_air, WifiSecurity::Owe | WifiSecurity::Open),
        WifiSecurity::Open | WifiSecurity::Enterprise => on_air == *of,
        _ => on_air.asks(),
    })
}

/// The profile is for `iface`, or for any.
fn nm_joins_on((.., of): &Profile, iface: Option<&str>) -> bool {
    iface.is_none() || of.is_none() || of.as_deref() == iface
}

/// What NetworkManager said before and need not be asked again: each saved
/// network, access point and device is a call of its own, and one link
/// changing asks for them all.
#[derive(Default)]
pub struct NmKnown {
    /// Whose words these are. Another NetworkManager has said nothing yet.
    owner: String,
    /// The profiles, with the network of those that are for Wi-Fi.
    profiles: HashMap<OwnedObjectPath, Option<Profile>>,
    /// Since when: somebody else may change one, and nothing here hears it.
    profiles_at: Option<std::time::Instant>,
    /// Which devices are not Wi-Fi.
    others: std::collections::HashSet<String>,
    /// The access points, as of the scan that ended at `last_scan`.
    aps: HashMap<String, Props>,
    last_scan: Option<i64>,
}

/// How long what a profile says is taken for granted.
const NM_PROFILES_FOR: std::time::Duration = std::time::Duration::from_secs(60);

/// Tablet changed a profile itself.
static NM_CHANGED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn nm_changed() {
    NM_CHANGED.store(true, std::sync::atomic::Ordering::Release);
}

/// One call. `None` when it was refused, as for what went away meanwhile; an
/// error when nobody answers, and asking on only waits longer.
fn nm_call<B>(
    conn: &Connection,
    owner: &str,
    path: &str,
    iface: &str,
    method: &str,
    body: &B,
) -> Result<Option<zbus::Message>>
where
    B: serde::ser::Serialize + zbus::DynamicType,
{
    let began = std::time::Instant::now();
    match zbus::block_on(conn.call_method(Some(owner), path, Some(iface), method, body)) {
        Ok(m) => Ok(Some(m)),
        Err(e) if began.elapsed() >= dbus::HUNG => {
            Err(anyhow!("NetworkManager does not answer: {e}"))
        }
        Err(_) => Ok(None),
    }
}

/// An object's properties on `iface`; none when it has gone.
fn nm_props(conn: &Connection, owner: &str, path: &str, iface: &str) -> Result<Props> {
    let reply = nm_call(conn, owner, path, dbus::PROPERTIES, "GetAll", &(iface,))?;
    Ok(reply
        .and_then(|r| r.body().deserialize::<HashMap<String, OwnedVariant>>().ok())
        .map(|m| dbus::props(&m))
        .unwrap_or_default())
}

fn nm_wifi_device(
    conn: &Connection,
    owner: &str,
    others: &mut std::collections::HashSet<String>,
) -> Result<(String, String)> {
    let devices: Vec<OwnedObjectPath> = nm_call(conn, owner, NM_PATH, NM_BUS, "GetDevices", &())?
        .and_then(|r| r.body().deserialize().ok())
        .unwrap_or_default();
    others.retain(|o| devices.iter().any(|d| d.as_str() == o));
    for dev in devices {
        if others.contains(dev.as_str()) {
            continue;
        }
        let p = nm_props(conn, owner, dev.as_str(), NM_DEVICE)?;
        match p.get("DeviceType").and_then(Value::as_i64) {
            Some(NM_DEVICE_TYPE_WIFI) => {
                let name = p.get("Interface").and_then(Value::as_str);
                return Ok((dev.to_string(), name.unwrap_or_default().to_string()));
            }
            Some(_) => {
                others.insert(dev.to_string());
            }
            None => {}
        }
    }
    Err(anyhow!("no Wi-Fi device found in NetworkManager"))
}

/// The saved networks, for `iface` only those it can join: NetworkManager ties
/// a profile to the interface it was made on, and refuses it on another. A
/// profile that is in `known` is not asked about again.
fn nm_saved_connections(
    conn: &Connection,
    owner: &str,
    iface: Option<&str>,
    known: &mut HashMap<OwnedObjectPath, Option<Profile>>,
) -> Result<Saved> {
    let paths: Vec<OwnedObjectPath> = nm_call(
        conn,
        owner,
        "/org/freedesktop/NetworkManager/Settings",
        "org.freedesktop.NetworkManager.Settings",
        "ListConnections",
        &(),
    )?
    .and_then(|r| r.body().deserialize().ok())
    .unwrap_or_default();
    known.retain(|k, _| paths.contains(k));
    let mut out = Saved::new();
    for p in paths {
        if !known.contains_key(&p) {
            let Some(r) = nm_call(conn, owner, p.as_str(), NM_CONNECTION, "GetSettings", &())?
            else {
                continue;
            };
            let Ok(settings) = r
                .body()
                .deserialize::<HashMap<String, HashMap<String, OwnedVariant>>>()
            else {
                continue;
            };
            known.insert(p.clone(), nm_wifi_profile(&settings));
        }
        if let Some(profile) = &known[&p]
            && nm_joins_on(profile, iface)
        {
            let (ssid, auto, sec, _) = profile;
            out.entry(ssid.clone()).or_default().push((p, *auto, *sec));
        }
    }
    Ok(out)
}

/// What a profile says of its network, if it is a Wi-Fi one.
fn nm_wifi_profile(settings: &HashMap<String, HashMap<String, OwnedVariant>>) -> Option<Profile> {
    let Value::Bytes(ssid) = dbus::value(settings.get("802-11-wireless")?.get("ssid")?) else {
        return None;
    };
    let of = |key| Some(dbus::value(settings.get("connection")?.get(key)?));
    let auto = of("autoconnect").and_then(|v| v.as_bool()).unwrap_or(true);
    let iface = of("interface-name")
        .and_then(|v| v.as_str().map(String::from))
        .filter(|i| !i.is_empty());
    let key_mgmt = settings
        .get("802-11-wireless-security")
        .and_then(|s| s.get("key-mgmt"))
        .map(|v| dbus::value(v));
    let sec = match key_mgmt.as_ref().and_then(Value::as_str) {
        None => WifiSecurity::Open,
        Some("owe") => WifiSecurity::Owe,
        Some("sae") => WifiSecurity::Wpa3,
        Some(k) if k.starts_with("wpa-eap") => WifiSecurity::Enterprise,
        Some(_) => WifiSecurity::Wpa2,
    };
    let ssid = String::from_utf8_lossy(&ssid).into_owned();
    Some((ssid, auto, sec, iface))
}

/// The access point's name as it is on the air, and what joining it takes.
fn nm_ap(p: &Props) -> Option<(&[u8], WifiSecurity)> {
    let Some(Value::Bytes(ssid)) = p.get("Ssid") else {
        return None;
    };
    let n = |k: &str| p.get(k).and_then(Value::as_i64).unwrap_or(0);
    let sec = WifiSecurity::from_nm(n("Flags"), n("WpaFlags"), n("RsnFlags"));
    (!ssid.is_empty()).then_some((ssid, sec))
}

/// Which of the access points of one name a join is for: one that asks for
/// the passphrase there is, else one that is saved, and an open one last.
fn nm_pick(
    found: Vec<(Vec<u8>, WifiSecurity)>,
    passphrase: bool,
    profiles: &[(OwnedObjectPath, bool, WifiSecurity)],
) -> Option<(Vec<u8>, WifiSecurity)> {
    found.into_iter().min_by_key(|(_, s)| {
        let saved = nm_fitting(profiles, *s).is_some();
        (passphrase && !s.asks(), !saved, *s == WifiSecurity::Open)
    })
}

fn nm_access_points(conn: &Connection, owner: &str, dev: &str) -> Result<Vec<OwnedObjectPath>> {
    Ok(
        nm_call(conn, owner, dev, NM_WIRELESS, "GetAllAccessPoints", &())?
            .and_then(|r| r.body().deserialize().ok())
            .unwrap_or_default(),
    )
}

fn nm_read(conn: &Connection, known: &mut NmKnown) -> Result<WifiState> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let owner = owner.as_str();
    if known.owner != owner {
        *known = NmKnown {
            owner: owner.to_string(),
            ..Default::default()
        };
    }
    let mut state = WifiState {
        backend: "networkmanager".into(),
        ..Default::default()
    };
    state.powered = nm_call(
        conn,
        owner,
        NM_PATH,
        dbus::PROPERTIES,
        "Get",
        &(NM_BUS, "WirelessEnabled"),
    )?
    .and_then(|r| r.body().deserialize::<OwnedVariant>().ok())
    .and_then(|v| dbus::value(&v).as_bool())
    .unwrap_or(false);
    let Ok((dev_path, iface)) = nm_wifi_device(conn, owner, &mut known.others) else {
        return Ok(state);
    };
    state.device = Some(iface.clone());
    let changed = NM_CHANGED.swap(false, std::sync::atomic::Ordering::AcqRel);
    if changed
        || known
            .profiles_at
            .is_none_or(|t| t.elapsed() > NM_PROFILES_FOR)
    {
        known.profiles.clear();
        known.profiles_at = Some(std::time::Instant::now());
    }
    let saved = nm_saved_connections(conn, owner, Some(&iface), &mut known.profiles)?;
    let wireless = nm_props(conn, owner, &dev_path, NM_WIRELESS)?;
    let active_ap = wireless
        .get("ActiveAccessPoint")
        .and_then(Value::as_str)
        .unwrap_or_default();
    state.last_scan = wireless.get("LastScan").and_then(Value::as_i64);
    if state.last_scan.is_none() || state.last_scan != known.last_scan {
        known.aps.clear();
        known.last_scan = state.last_scan;
    }
    let paths = nm_access_points(conn, owner, &dev_path)?;
    known
        .aps
        .retain(|k, _| paths.iter().any(|p| p.as_str() == k));
    // An open twin is a network of its own, not another access point of yours.
    let mut by_ssid: HashMap<(String, bool), WifiNetwork> = HashMap::new();
    for ap in paths {
        // The one in use has a signal of its own between scans.
        if ap.as_str() == active_ap || !known.aps.contains_key(ap.as_str()) {
            let p = nm_props(conn, owner, ap.as_str(), NM_AP)?;
            known.aps.insert(ap.to_string(), p);
        }
        let p = &known.aps[ap.as_str()];
        let Some((ssid, security)) = nm_ap(p) else {
            continue;
        };
        let ssid = String::from_utf8_lossy(ssid).into_owned();
        let strength = p.get("Strength").and_then(Value::as_i64).unwrap_or(0) as i32;
        let rssi_dbm = -90 + (strength * 50) / 100;
        let freq_mhz = p.get("Frequency").and_then(Value::as_i64).unwrap_or(0) as u32;
        let band = band_from_freq(freq_mhz).to_string();
        let connected = ap.as_str() == active_ap;
        // A twin that shares its name is not saved with it.
        let saved_info = saved.get(&ssid).and_then(|v| nm_fitting(v, security));
        if connected {
            state.active_ssid = Some(ssid.clone());
            state.active_rssi = Some(rssi_dbm);
            state.active_freq_mhz = (freq_mhz > 0).then_some(freq_mhz);
            state.active_band = (!band.is_empty()).then_some(band.clone());
        }
        let entry = WifiNetwork {
            id: ap.to_string(),
            ssid: ssid.clone(),
            band,
            freq_mhz,
            rssi_dbm,
            security,
            connected,
            saved: saved_info.is_some(),
            auto_connect: saved_info.map(|x| x.1).unwrap_or(false),
            hidden: false,
            portal: false,
        };
        let key = (ssid, security == WifiSecurity::Open);
        match by_ssid.get(&key) {
            Some(prev)
                if prev.connected || (!entry.connected && prev.rssi_dbm >= entry.rssi_dbm) => {}
            _ => {
                by_ssid.insert(key, entry);
            }
        }
    }
    state.networks = by_ssid.into_values().collect();
    Ok(state)
}

fn nm_set_power(conn: &Connection, enabled: bool) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    nm_ask();
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        NM_PATH,
        Some(dbus::PROPERTIES),
        "Set",
        &(NM_BUS, "WirelessEnabled", zbus::Variant::from(enabled)),
    ))?;
    Ok(())
}

fn nm_scan(conn: &Connection) -> Result<Option<i64>> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let (dev_path, _) = nm_wifi_device(conn, &owner, &mut Default::default())?;
    // NetworkManager scans by itself too, so what was last read is no guide.
    let before = nm_props(conn, &owner, &dev_path, NM_WIRELESS)?
        .get("LastScan")
        .and_then(Value::as_i64);
    let opts: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        dev_path.as_str(),
        Some("org.freedesktop.NetworkManager.Device.Wireless"),
        "RequestScan",
        &(opts,),
    ))?;
    Ok(before)
}

fn nm_connect(
    conn: &Connection,
    ssid: &str,
    passphrase: Option<SecretString>,
    security: Option<&str>,
    hidden: bool,
    auto_connect: bool,
) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let (dev_path, iface) = nm_wifi_device(conn, &owner, &mut Default::default())?;
    let mut resolved_sec = security.map(WifiSecurity::parse_slug);
    // A name that is not UTF-8 is only known here as it is shown. What is on
    // the air says it whole.
    let mut raw_ssid = ssid.as_bytes().to_vec();
    let saved = nm_saved_connections(conn, &owner, Some(&iface), &mut Default::default())?;
    let profiles = saved.get(ssid).map(Vec::as_slice).unwrap_or_default();
    if !hidden && (resolved_sec.is_none() || ssid.contains('\u{fffd}')) {
        let mut found = vec![];
        for ap in nm_access_points(conn, &owner, &dev_path)? {
            let p = nm_props(conn, &owner, ap.as_str(), NM_AP)?;
            if let Some((name, sec)) = nm_ap(&p)
                && String::from_utf8_lossy(name) == ssid
                && resolved_sec.is_none_or(|s| s == sec)
            {
                found.push((name.to_vec(), sec));
            }
        }
        if let Some((name, sec)) = nm_pick(found, passphrase.is_some(), profiles) {
            raw_ssid = name;
            resolved_sec = Some(sec);
        }
    }
    // A passphrase is never for an open network's profile, nor an enterprise's.
    let profile = match resolved_sec.or(passphrase.as_ref().map(|_| WifiSecurity::Wpa2)) {
        Some(sec) => nm_fitting(profiles, sec),
        None => profiles.first(),
    };
    if resolved_sec == Some(WifiSecurity::Enterprise) && profile.is_none() {
        return Err(anyhow!(
            "802.1X Enterprise Wi-Fi requires backend profile configuration"
        ));
    }
    // Without one NetworkManager would save an open network of this name, and
    // join any that turns up.
    if profile.is_none() && passphrase.is_none() {
        match resolved_sec {
            None if !hidden => return Err(anyhow!("network `{ssid}` not in scan results")),
            Some(sec) if sec.asks() => return Err(anyhow!("{ssid} asks for a passphrase")),
            _ => {}
        }
    }
    let key_mgmt = match resolved_sec {
        Some(WifiSecurity::Wpa3) => Some("sae"),
        Some(WifiSecurity::Owe) => Some("owe"),
        Some(WifiSecurity::Open) | Some(WifiSecurity::Enterprise) => None,
        _ => passphrase.as_ref().map(|_| "wpa-psk"),
    };
    if let Some((conn_path, _, _)) = profile {
        if resolved_sec.is_none_or(WifiSecurity::asks)
            && let Some(pw) = &passphrase
        {
            let sr = zbus::block_on(conn.call_method(
                Some(owner.as_str()),
                conn_path.as_str(),
                Some("org.freedesktop.NetworkManager.Settings.Connection"),
                "GetSettings",
                &(),
            ))?;
            let mut settings: HashMap<String, HashMap<String, OwnedVariant>> =
                sr.body().deserialize()?;
            settings.entry("connection".into()).or_default().insert(
                "autoconnect".into(),
                OwnedVariant::try_from(zbus::Variant::from(auto_connect))?,
            );
            let wsec = settings
                .entry("802-11-wireless-security".into())
                .or_default();
            wsec.insert(
                "key-mgmt".into(),
                OwnedVariant::try_from(zbus::Variant::from(key_mgmt.unwrap_or("wpa-psk")))?,
            );
            wsec.insert(
                "psk".into(),
                OwnedVariant::try_from(zbus::Variant::from(pw.as_str()))?,
            );
            zbus::block_on(conn.call_method(
                Some(owner.as_str()),
                conn_path.as_str(),
                Some("org.freedesktop.NetworkManager.Settings.Connection"),
                "Update",
                &(settings,),
            ))?;
        }
        let root = zbus::ObjectPath::try_from("/")?;
        let cp = zbus::ObjectPath::try_from(conn_path.as_str())?;
        let dp = zbus::ObjectPath::try_from(dev_path.as_str())?;
        let asked = nm_ask();
        let reply = zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            NM_PATH,
            Some(NM_BUS),
            "ActivateConnection",
            &(cp, dp, root),
        ))?;
        return nm_joined(conn, &owner, ssid, reply.body().deserialize()?, asked);
    }
    // Build in-memory NM settings dict; passphrase is never written by Tablet.
    let mut con_sec: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    con_sec.insert("type", zbus::Variant::from("802-11-wireless"));
    con_sec.insert("id", zbus::Variant::from(ssid));
    con_sec.insert("autoconnect", zbus::Variant::from(auto_connect));

    let mut wifi_sec: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    wifi_sec.insert("ssid", zbus::Variant::from(raw_ssid));
    wifi_sec.insert("mode", zbus::Variant::from("infrastructure"));
    if hidden {
        wifi_sec.insert("hidden", zbus::Variant::from(true));
    }

    let mut settings: HashMap<&str, HashMap<&str, zbus::Variant<'_>>> = HashMap::new();
    settings.insert("connection", con_sec);
    settings.insert("802-11-wireless", wifi_sec);

    let mut wsec: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    if key_mgmt == Some("owe") {
        wsec.insert("key-mgmt", zbus::Variant::from("owe"));
    } else if let (Some(pw), Some(km)) = (&passphrase, key_mgmt) {
        wsec.insert("key-mgmt", zbus::Variant::from(km));
        wsec.insert("psk", zbus::Variant::from(pw.as_str()));
    }
    if !wsec.is_empty() {
        settings.insert("802-11-wireless-security", wsec);
    }
    let root = zbus::ObjectPath::try_from("/")?;
    let dev = zbus::ObjectPath::try_from(dev_path.as_str())?;
    let asked = nm_ask();
    let reply = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        NM_PATH,
        Some(NM_BUS),
        "AddAndActivateConnection",
        &(settings, dev, root),
    ))?;
    let (_, active): (OwnedObjectPath, OwnedObjectPath) = reply.body().deserialize()?;
    nm_joined(conn, &owner, ssid, active, asked)
}

/// How often this Wi-Fi was told where to be. A join that is not the last
/// thing asked for has not failed: it was given up.
static NM_ASKED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn nm_ask() -> u64 {
    NM_ASKED.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1
}

/// How long a join is waited for. One that takes longer may still succeed.
const NM_JOIN_FOR: std::time::Duration = std::time::Duration::from_secs(25);

/// NetworkManager answers when a join begins, and says nothing when it fails:
/// waits for what becomes of it, as iwd's `Connect` does.
fn nm_joined(
    conn: &Connection,
    owner: &str,
    ssid: &str,
    active: OwnedObjectPath,
    asked: u64,
) -> Result<()> {
    const ACTIVE: &str = "org.freedesktop.NetworkManager.Connection.Active";
    let began = std::time::Instant::now();
    while began.elapsed() < NM_JOIN_FOR {
        let p = nm_props(conn, owner, active.as_str(), ACTIVE)?;
        // `NMActiveConnectionState`; one that failed is soon gone.
        match p.get("State").and_then(Value::as_i64) {
            Some(0 | 1) => std::thread::sleep(std::time::Duration::from_millis(250)),
            Some(2) => return Ok(()),
            _ if NM_ASKED.load(std::sync::atomic::Ordering::Acquire) != asked => {
                return Err(anyhow!(
                    "gave up joining {ssid}: something else was asked for"
                ));
            }
            _ => {
                return Err(anyhow!(
                    "NetworkManager could not join {ssid}: out of reach, or a wrong passphrase (forget it to give another)"
                ));
            }
        }
    }
    Ok(())
}

fn nm_disconnect(conn: &Connection) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let (dev_path, _) = nm_wifi_device(conn, &owner, &mut Default::default())?;
    nm_ask();
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        dev_path.as_str(),
        Some("org.freedesktop.NetworkManager.Device"),
        "Disconnect",
        &(),
    ))?;
    Ok(())
}

fn nm_forget(conn: &Connection, ssid: &str) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let saved = nm_saved_connections(conn, &owner, None, &mut Default::default())?;
    let Some(matches) = saved.get(ssid) else {
        return Err(anyhow!("network `{ssid}` is not saved"));
    };
    for (path, _, _) in matches {
        zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            path.as_str(),
            Some("org.freedesktop.NetworkManager.Settings.Connection"),
            "Delete",
            &(),
        ))?;
    }
    Ok(())
}

fn nm_set_auto_connect(conn: &Connection, ssid: &str, enabled: bool) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let (_, iface) = nm_wifi_device(conn, &owner, &mut Default::default())?;
    let saved = nm_saved_connections(conn, &owner, Some(&iface), &mut Default::default())?;
    let (path, _, _) = saved
        .get(ssid)
        .and_then(|v| v.first())
        .ok_or_else(|| anyhow!("network `{ssid}` is not saved"))?;
    let sr = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        path.as_str(),
        Some("org.freedesktop.NetworkManager.Settings.Connection"),
        "GetSettings",
        &(),
    ))?;
    let mut settings: HashMap<String, HashMap<String, OwnedVariant>> = sr.body().deserialize()?;
    let con = settings.entry("connection".into()).or_default();
    con.insert(
        "autoconnect".into(),
        OwnedVariant::try_from(zbus::Variant::from(enabled))?,
    );
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        path.as_str(),
        Some("org.freedesktop.NetworkManager.Settings.Connection"),
        "Update",
        &(settings,),
    ))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Variant;

    /// Both were in range, and which one `connect` found first was up to a
    /// `HashMap`: a passphrase network's Join could land on the open twin.
    #[test]
    fn an_open_twin_is_not_the_network_asked_for() {
        let net = |name: &str, kind: &str, saved: bool| {
            let mut p: HashMap<String, OwnedVariant> = HashMap::new();
            let v = |v: Variant<'_>| OwnedVariant::try_from(v).unwrap();
            p.insert("Name".into(), v(name.into()));
            p.insert("Type".into(), v(kind.into()));
            if saved {
                p.insert("KnownNetwork".into(), v("/saved".into()));
            }
            HashMap::from([("net.connman.iwd.Network".to_string(), p)])
        };
        let path = |p: &str| OwnedObjectPath::try_from(p).unwrap();
        let mut objs = ManagedObjects::from([
            (path("/a_open"), net("Home", "open", false)),
            (path("/b_psk"), net("Home", "psk", false)),
            (path("/c_psk"), net("Other", "psk", true)),
        ]);
        let found = |objs: &ManagedObjects, sec| {
            iwd_network(objs, "Home", sec).map(|(p, _, _)| p.to_string())
        };
        assert_eq!(found(&objs, Some("wpa2")).as_deref(), Some("/b_psk"));
        assert_eq!(found(&objs, Some("open")).as_deref(), Some("/a_open"));
        assert_eq!(found(&objs, Some("enterprise")), None);
        assert_eq!(found(&objs, None).as_deref(), Some("/b_psk"));
        objs.insert(path("/a_open"), net("Home", "open", true));
        assert_eq!(found(&objs, None).as_deref(), Some("/a_open"), "the saved");
    }

    /// The one NetworkManager listed first was joined: an open twin, without
    /// the passphrase that was given.
    #[test]
    fn an_open_twin_is_last_on_networkmanager_too() {
        use WifiSecurity::*;
        let pick = |all: &[WifiSecurity], pw| {
            let found = all.iter().map(|s| (b"Home".to_vec(), *s)).collect();
            nm_pick(found, pw, &[]).map(|(_, s)| s)
        };
        assert_eq!(pick(&[Open, Wpa2], true), Some(Wpa2));
        assert_eq!(pick(&[Open, Wpa2], false), Some(Wpa2));
        assert_eq!(pick(&[Open, Enterprise, Wpa3], true), Some(Wpa3));
        assert_eq!(pick(&[Open], true), Some(Open));
        assert_eq!(pick(&[], true), None);
    }

    /// The open network's profile was taken for the protected one of its
    /// name: joined in its place, or given its passphrase.
    #[test]
    fn a_profile_is_only_for_networks_it_can_join() {
        use WifiSecurity::*;
        let at = |s: &str| OwnedObjectPath::try_from(format!("/{s}")).unwrap();
        let saved = |all: &[WifiSecurity]| -> Vec<_> {
            all.iter().map(|s| (at(s.slug()), true, *s)).collect()
        };
        let fits = |of, on_air| nm_fitting(&saved(&[of]), on_air).is_some();
        assert!(fits(Wpa2, Wpa2) && fits(Wpa2, Wpa3) && fits(Wpa3, Wpa2));
        assert!(!fits(Wpa2, Open) && !fits(Wpa2, Enterprise) && !fits(Open, Wpa2));
        assert!(!fits(Enterprise, Wpa2) && fits(Enterprise, Enterprise));
        assert!(fits(Owe, Open) && !fits(Open, Owe));
        let both = saved(&[Open, Wpa2]);
        assert_eq!(nm_fitting(&both, Wpa2).unwrap().0, at("wpa2"));
        let found = || vec![(b"Cafe".to_vec(), Wpa2), (b"Cafe".to_vec(), Open)];
        let pick = |pw| nm_pick(found(), pw, &saved(&[Open])).unwrap().1;
        assert_eq!(pick(false), Open, "the saved one");
        assert_eq!(pick(true), Wpa2, "the one the passphrase is for");
    }

    /// The profile of another adapter was the one that was joined, which
    /// NetworkManager refuses, also with this one's own saved beside it.
    #[test]
    fn a_profile_of_another_interface_is_not_this_one_s() {
        let v = |v: Variant<'_>| OwnedVariant::try_from(v).unwrap();
        let joins = |of: Option<&str>, on| {
            let mut c = HashMap::from([("id".to_string(), v("Home".into()))]);
            if let Some(n) = of {
                c.insert("interface-name".into(), v(n.into()));
            }
            let w = HashMap::from([("ssid".to_string(), v(b"Home".to_vec().into()))]);
            let s = HashMap::from([("connection".into(), c), ("802-11-wireless".into(), w)]);
            nm_joins_on(&nm_wifi_profile(&s).unwrap(), on)
        };
        assert!(joins(Some("wlan1"), Some("wlan1")) && !joins(Some("wlan0"), Some("wlan1")));
        assert!(joins(None, Some("wlan1")) && joins(Some("wlan0"), None));
    }
}
