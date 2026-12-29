//! Multi-backend Wi-Fi driver supporting `net.connman.iwd` (for
//! `systemd-networkd` setups) and `org.freedesktop.NetworkManager`
//! (for laptops). Passphrases are held in memory for the D-Bus handshake and
//! never logged or persisted by Tablet.

use super::dbus;
use anyhow::{Result, anyhow};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tablet_core::network::{WifiNetwork, WifiSecurity, WifiState, band_from_freq};
use tablet_core::openvpn::Value;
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

/// Reads current Wi-Fi radio state and scanned networks.
pub fn read(conn: &Connection, pref: &str, rfkill_blocked: bool) -> WifiState {
    let backend = detect(conn, pref);
    let mut state = match backend {
        WifiBackend::Iwd => iwd_read(conn).unwrap_or_else(|e| {
            log!("tablet: iwd read: {e:#}");
            WifiState {
                backend: "iwd".into(),
                ..Default::default()
            }
        }),
        WifiBackend::NetworkManager => nm_read(conn).unwrap_or_else(|e| {
            log!("tablet: NetworkManager read: {e:#}");
            WifiState {
                backend: "networkmanager".into(),
                ..Default::default()
            }
        }),
        WifiBackend::None => WifiState {
            backend: "none".into(),
            ..Default::default()
        },
    };
    state.rfkill_blocked = rfkill_blocked;
    state.networks.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then(b.rssi_dbm.cmp(&a.rssi_dbm))
    });
    state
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

pub fn scan(conn: &Connection, pref: &str) -> Result<()> {
    match detect(conn, pref) {
        WifiBackend::Iwd => iwd_scan(conn),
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
        WifiBackend::Iwd => iwd_connect(conn, ssid, passphrase, hidden, auto_connect),
        WifiBackend::NetworkManager => {
            nm_connect(conn, ssid, passphrase, security, hidden, auto_connect)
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
        WifiBackend::NetworkManager => nm_set_auto_connect(conn, ssid, enabled),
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
    let mut known: HashMap<String, (bool, String)> = HashMap::new();
    for (path, ifaces) in &objs {
        if let Some(kn) = ifaces.get("net.connman.iwd.KnownNetwork") {
            let p = dbus::props(kn);
            if let Some(name) = p.get("Name").and_then(Value::as_str) {
                let auto = p
                    .get("AutoConnect")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                known.insert(name.to_string(), (auto, path.to_string()));
            }
        }
    }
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
                let saved_info = known.get(&ssid);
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
                    saved: saved_info.is_some(),
                    auto_connect: saved_info.map(|x| x.0).unwrap_or(false),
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

fn iwd_connect(
    conn: &Connection,
    ssid: &str,
    passphrase: Option<SecretString>,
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
    let is_known = objs.values().any(|ifaces| {
        ifaces
            .get("net.connman.iwd.KnownNetwork")
            .is_some_and(|kn| dbus::props(kn).get("Name").and_then(Value::as_str) == Some(ssid))
    });
    let is_enterprise = !hidden
        && objs.values().any(|ifaces| {
            ifaces.get("net.connman.iwd.Network").is_some_and(|net| {
                let p = dbus::props(net);
                p.get("Name").and_then(Value::as_str) == Some(ssid)
                    && p.get("Type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("8021x"))
            })
        });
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
        let outcome: Result<()> = if hidden {
            conn.call_method(
                Some(owner.as_str()),
                station_path.as_str(),
                Some("net.connman.iwd.Station"),
                "ConnectHiddenNetwork",
                &(ssid,),
            )
            .await
            .map(|_| ())
            .map_err(|e| anyhow!("{e}"))
        } else {
            let net_path = objs.iter().find_map(|(path, ifaces)| {
                let net = ifaces.get("net.connman.iwd.Network")?;
                let name = dbus::props(net)
                    .get("Name")
                    .and_then(Value::as_str)?
                    .to_string();
                (name == ssid).then(|| path.clone())
            });
            match net_path {
                Some(p) => conn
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
                None => Err(anyhow!("network `{ssid}` not in scan results")),
            }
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
        let _ = iwd_set_auto_connect(conn, ssid, false);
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
    let path = objs
        .iter()
        .find_map(|(path, ifaces)| {
            let kn = ifaces.get("net.connman.iwd.KnownNetwork")?;
            let name = dbus::props(kn)
                .get("Name")
                .and_then(Value::as_str)?
                .to_string();
            (name == ssid).then(|| path.clone())
        })
        .ok_or_else(|| anyhow!("network `{ssid}` is not saved"))?;
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        path.as_str(),
        Some("net.connman.iwd.KnownNetwork"),
        "Forget",
        &(),
    ))?;
    Ok(())
}

fn iwd_set_auto_connect(conn: &Connection, ssid: &str, enabled: bool) -> Result<()> {
    let objs = iwd_objects(conn)?;
    let owner = dbus::owner(conn, IWD_BUS)?.ok_or_else(|| anyhow!("iwd is not running"))?;
    let path = objs
        .iter()
        .find_map(|(path, ifaces)| {
            let kn = ifaces.get("net.connman.iwd.KnownNetwork")?;
            let name = dbus::props(kn)
                .get("Name")
                .and_then(Value::as_str)?
                .to_string();
            (name == ssid).then(|| path.clone())
        })
        .ok_or_else(|| anyhow!("network `{ssid}` is not saved"))?;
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
    Ok(())
}

// ---------------------------------------------------------------------------
// org.freedesktop.NetworkManager backend (laptops)
// ---------------------------------------------------------------------------

const NM_PATH: &str = "/org/freedesktop/NetworkManager";
const NM_DEVICE_TYPE_WIFI: i64 = 2;

fn nm_wifi_device(conn: &Connection, owner: &str) -> Result<(String, String)> {
    let reply =
        zbus::block_on(conn.call_method(Some(owner), NM_PATH, Some(NM_BUS), "GetDevices", &()))?;
    let devices: Vec<OwnedObjectPath> = reply.body().deserialize()?;
    for dev in devices {
        let Ok(t) = zbus::block_on(conn.call_method(
            Some(owner),
            dev.as_str(),
            Some(dbus::PROPERTIES),
            "GetAll",
            &("org.freedesktop.NetworkManager.Device",),
        )) else {
            continue;
        };
        let Ok(map) = t.body().deserialize::<HashMap<String, OwnedVariant>>() else {
            continue;
        };
        let p = dbus::props(&map);
        if p.get("DeviceType").and_then(Value::as_i64) == Some(NM_DEVICE_TYPE_WIFI) {
            let name = p
                .get("Interface")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            return Ok((dev.to_string(), name));
        }
    }
    Err(anyhow!("no Wi-Fi device found in NetworkManager"))
}

fn nm_saved_connections(
    conn: &Connection,
    owner: &str,
) -> HashMap<String, Vec<(OwnedObjectPath, bool)>> {
    let mut out: HashMap<String, Vec<(OwnedObjectPath, bool)>> = HashMap::new();
    let Ok(r) = zbus::block_on(conn.call_method(
        Some(owner),
        "/org/freedesktop/NetworkManager/Settings",
        Some("org.freedesktop.NetworkManager.Settings"),
        "ListConnections",
        &(),
    )) else {
        return out;
    };
    let Ok(paths) = r.body().deserialize::<Vec<OwnedObjectPath>>() else {
        return out;
    };
    for p in paths {
        let Ok(sr) = zbus::block_on(conn.call_method(
            Some(owner),
            p.as_str(),
            Some("org.freedesktop.NetworkManager.Settings.Connection"),
            "GetSettings",
            &(),
        )) else {
            continue;
        };
        let Ok(settings) = sr
            .body()
            .deserialize::<HashMap<String, HashMap<String, OwnedVariant>>>()
        else {
            continue;
        };
        let Some(wifi) = settings.get("802-11-wireless") else {
            continue;
        };
        let ssid = wifi.get("ssid").and_then(|v| match dbus::value(v) {
            Value::Bytes(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        });
        let auto = settings
            .get("connection")
            .and_then(|c| c.get("autoconnect"))
            .and_then(|v| dbus::value(v).as_bool())
            .unwrap_or(true);
        if let Some(s) = ssid {
            out.entry(s).or_default().push((p, auto));
        }
    }
    out
}

fn nm_read(conn: &Connection) -> Result<WifiState> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let mut state = WifiState {
        backend: "networkmanager".into(),
        ..Default::default()
    };
    let powered = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        NM_PATH,
        Some(dbus::PROPERTIES),
        "Get",
        &(NM_BUS, "WirelessEnabled"),
    ))
    .ok()
    .and_then(|r| r.body().deserialize::<OwnedVariant>().ok())
    .and_then(|v| dbus::value(&v).as_bool())
    .unwrap_or(false);
    state.powered = powered;
    let Ok((dev_path, iface)) = nm_wifi_device(conn, &owner) else {
        return Ok(state);
    };
    state.device = Some(iface);
    let saved = nm_saved_connections(conn, &owner);
    let active_ap = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        dev_path.as_str(),
        Some(dbus::PROPERTIES),
        "Get",
        &(
            "org.freedesktop.NetworkManager.Device.Wireless",
            "ActiveAccessPoint",
        ),
    ))
    .ok()
    .and_then(|r| r.body().deserialize::<OwnedVariant>().ok())
    .and_then(|v| dbus::value(&v).as_str().map(str::to_string))
    .unwrap_or_default();

    let Ok(r) = zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        dev_path.as_str(),
        Some("org.freedesktop.NetworkManager.Device.Wireless"),
        "GetAllAccessPoints",
        &(),
    )) else {
        return Ok(state);
    };
    let aps: Vec<OwnedObjectPath> = r.body().deserialize().unwrap_or_default();
    let mut by_ssid: HashMap<String, WifiNetwork> = HashMap::new();
    for ap in aps {
        let Ok(ar) = zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            ap.as_str(),
            Some(dbus::PROPERTIES),
            "GetAll",
            &("org.freedesktop.NetworkManager.AccessPoint",),
        )) else {
            continue;
        };
        let Ok(map) = ar.body().deserialize::<HashMap<String, OwnedVariant>>() else {
            continue;
        };
        let p = dbus::props(&map);
        let ssid = match p.get("Ssid") {
            Some(Value::Bytes(b)) => String::from_utf8_lossy(b).into_owned(),
            _ => continue,
        };
        if ssid.is_empty() {
            continue;
        }
        let strength = p.get("Strength").and_then(Value::as_i64).unwrap_or(0) as i32;
        let rssi_dbm = -90 + (strength * 50) / 100;
        let freq_mhz = p.get("Frequency").and_then(Value::as_i64).unwrap_or(0) as u32;
        let band = band_from_freq(freq_mhz).to_string();
        let wpa = p.get("WpaFlags").and_then(Value::as_i64).unwrap_or(0);
        let rsn = p.get("RsnFlags").and_then(Value::as_i64).unwrap_or(0);
        let flags = p.get("Flags").and_then(Value::as_i64).unwrap_or(0);
        let security = if rsn == 0 && wpa == 0 && (flags & 1) == 0 {
            WifiSecurity::Open
        } else if (rsn & 0x400) != 0 {
            WifiSecurity::Wpa3
        } else if (rsn & 0x200) != 0 || (wpa & 0x200) != 0 {
            WifiSecurity::Enterprise
        } else {
            WifiSecurity::Wpa2
        };
        let connected = ap.as_str() == active_ap;
        let saved_info = saved.get(&ssid).and_then(|v| v.first());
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
        match by_ssid.get(&ssid) {
            Some(prev)
                if prev.connected || (!entry.connected && prev.rssi_dbm >= entry.rssi_dbm) => {}
            _ => {
                by_ssid.insert(ssid, entry);
            }
        }
    }
    state.networks = by_ssid.into_values().collect();
    Ok(state)
}

fn nm_set_power(conn: &Connection, enabled: bool) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        NM_PATH,
        Some(dbus::PROPERTIES),
        "Set",
        &(NM_BUS, "WirelessEnabled", zbus::Variant::from(enabled)),
    ))?;
    Ok(())
}

fn nm_scan(conn: &Connection) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let (dev_path, _) = nm_wifi_device(conn, &owner)?;
    let opts: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    zbus::block_on(conn.call_method(
        Some(owner.as_str()),
        dev_path.as_str(),
        Some("org.freedesktop.NetworkManager.Device.Wireless"),
        "RequestScan",
        &(opts,),
    ))?;
    Ok(())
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
    let (dev_path, _) = nm_wifi_device(conn, &owner)?;
    let resolved_sec = if let Some(s) = security {
        match s.to_ascii_lowercase().as_str() {
            "open" => Some(WifiSecurity::Open),
            "wpa3" | "sae" => Some(WifiSecurity::Wpa3),
            "enterprise" | "8021x" | "802.1x" => Some(WifiSecurity::Enterprise),
            _ => Some(WifiSecurity::Wpa2),
        }
    } else if !hidden {
        nm_read(conn).ok().and_then(|st| {
            st.networks
                .into_iter()
                .find(|n| n.ssid == ssid)
                .map(|n| n.security)
        })
    } else {
        None
    };
    let saved = nm_saved_connections(conn, &owner);
    let is_saved = saved.contains_key(ssid);
    if resolved_sec == Some(WifiSecurity::Enterprise) && !is_saved {
        return Err(anyhow!(
            "802.1X Enterprise Wi-Fi requires backend profile configuration"
        ));
    }
    let key_mgmt = match resolved_sec {
        Some(WifiSecurity::Wpa3) => Some("sae"),
        Some(WifiSecurity::Open) | Some(WifiSecurity::Enterprise) => None,
        _ => passphrase.as_ref().map(|_| "wpa-psk"),
    };
    if let Some((conn_path, _)) = saved.get(ssid).and_then(|v| v.first()) {
        if resolved_sec != Some(WifiSecurity::Enterprise)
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
        zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            NM_PATH,
            Some(NM_BUS),
            "ActivateConnection",
            &(cp, dp, root),
        ))?;
        return Ok(());
    }
    // Build in-memory NM settings dict; passphrase is never written by Tablet.
    let mut con_sec: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    con_sec.insert("type", zbus::Variant::from("802-11-wireless"));
    con_sec.insert("id", zbus::Variant::from(ssid));
    con_sec.insert("autoconnect", zbus::Variant::from(auto_connect));

    let mut wifi_sec: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
    wifi_sec.insert("ssid", zbus::Variant::from(ssid.as_bytes().to_vec()));
    wifi_sec.insert("mode", zbus::Variant::from("infrastructure"));
    if hidden {
        wifi_sec.insert("hidden", zbus::Variant::from(true));
    }

    let mut settings: HashMap<&str, HashMap<&str, zbus::Variant<'_>>> = HashMap::new();
    settings.insert("connection", con_sec);
    settings.insert("802-11-wireless", wifi_sec);

    if let (Some(pw), Some(km)) = (&passphrase, key_mgmt) {
        let mut wsec: HashMap<&str, zbus::Variant<'_>> = HashMap::new();
        wsec.insert("key-mgmt", zbus::Variant::from(km));
        wsec.insert("psk", zbus::Variant::from(pw.as_str()));
        settings.insert("802-11-wireless-security", wsec);
        let root = zbus::ObjectPath::try_from("/")?;
        let dev = zbus::ObjectPath::try_from(dev_path.as_str())?;
        zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            NM_PATH,
            Some(NM_BUS),
            "AddAndActivateConnection",
            &(settings, dev, root),
        ))?;
    } else {
        let root = zbus::ObjectPath::try_from("/")?;
        let dev = zbus::ObjectPath::try_from(dev_path.as_str())?;
        zbus::block_on(conn.call_method(
            Some(owner.as_str()),
            NM_PATH,
            Some(NM_BUS),
            "AddAndActivateConnection",
            &(settings, dev, root),
        ))?;
    }
    Ok(())
}

fn nm_disconnect(conn: &Connection) -> Result<()> {
    let owner =
        dbus::owner(conn, NM_BUS)?.ok_or_else(|| anyhow!("NetworkManager is not running"))?;
    let (dev_path, _) = nm_wifi_device(conn, &owner)?;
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
    let saved = nm_saved_connections(conn, &owner);
    let Some(matches) = saved.get(ssid) else {
        return Err(anyhow!("network `{ssid}` is not saved"));
    };
    for (path, _) in matches {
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
    let saved = nm_saved_connections(conn, &owner);
    let (path, _) = saved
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
