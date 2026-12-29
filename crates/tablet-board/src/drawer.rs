//! The drawer: an agent's request when one waits, then four tabs. Now has
//! each profile's state, its traffic and the buttons that fit it; Checks
//! has the probes, the tunnel's DNS and openvpn3's counters; Doctor has
//! openvpn3's health; History has what happened.

use bar_anchor::Anchor;
use bar_anchor::drawer::{self, Close, Drawer, Opening, Options, Presence, ToggleAction};
use bar_anchor::keys::{self, Nav, NavKeys, Press};
use bar_anchor::widgets::{self, Again, Footer, Header, Notice, Status, Tabs, Tone, clear};
use gtk::prelude::*;
use gtk::{gdk, glib};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tablet_core::config::Config;
use tablet_core::model::{Phase, ProfileView, Snapshot};
use tablet_core::protocol::{Event, Request};
use tablet_core::text::{ago, bytes, rate, span, when};
use tablet_core::view::{self, Act};

pub enum Msg {
    /// Another app's drawer opened: close this one.
    OtherDrawerOpened,
    Event(Event),
    /// The daemon is there (again).
    Up,
    /// The daemon answered a visibility report.
    Alive,
    /// Reply to a quiet-period ping, tagged with its sequence number.
    Pong {
        seq: u64,
        ok: bool,
    },
    /// The daemon's stream ended: what is shown is the last there was.
    Lost,
    /// The config changed.
    Config,
    /// A command the user gave failed.
    Error(String),
    /// A command said what it did.
    Said(String),
    /// On-demand public egress IP returned by `Reveal`.
    Egress(String),
    /// On-demand egress lookup failed; clears `egress_pending`.
    EgressFailed(String),
}

const DOT: &str = "\u{25cf}";
const OK: &str = "\u{2713}";
const BAD: &str = "\u{2717}";
/// Seconds of traffic the graph keeps.
const GRAPH_SECS: usize = 60;
/// How long a command's message stays in the notice line, and an error.
const NOTICE_FOR: Duration = Duration::from_secs(4);
const ERROR_FOR: Duration = Duration::from_secs(15);
/// After this long without hearing from the daemon while open, ask it with
/// `Ping` before treating it as offline.
const QUIET_FOR: f64 = 20.0;
/// How long the hidden drawer stays resident before exiting cleanly.
const IDLE_EXIT: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PingOutcome {
    Stale,
    Alive { recovered: bool },
    Lost { changed: bool },
}

/// Tracks daemon liveness so opening after a hidden period or idling while
/// open never falsely flashes offline.
#[derive(Clone, Copy, Default)]
struct Liveness {
    /// Since when there is no daemon behind this.
    lost: Option<f64>,
    /// When the last snapshot or ping reply came.
    heard: f64,
    /// A quiet-period ping is already in flight.
    pinging: bool,
    /// Bumped on reconnect, heard updates, and new pings to drop stale replies.
    seq: u64,
}

impl Liveness {
    /// Records a snapshot or visibility reply; returns true when recovering from lost.
    fn heard_now(&mut self, now: f64) -> bool {
        self.seq = self.seq.wrapping_add(1);
        self.pinging = false;
        self.heard = now;
        self.lost.take().is_some()
    }

    /// Invalidates any in-flight ping after the daemon link reconnects.
    fn reconnected(&mut self) {
        self.seq = self.seq.wrapping_add(1);
        self.pinging = false;
    }

    /// Resets the quiet timer on open/show unless already known offline.
    fn opened(&mut self, now: f64) {
        if self.lost.is_none() {
            self.heard = now;
        }
    }

    /// Marks the daemon offline; returns true on transition from online.
    fn lose(&mut self, now: f64) -> bool {
        self.seq = self.seq.wrapping_add(1);
        self.pinging = false;
        if self.lost.is_none() {
            let at = self.heard;
            self.lost = Some(if at > 0.0 { at } else { now });
            true
        } else {
            false
        }
    }

    /// Starts one quiet-period ping when open past [`QUIET_FOR`], returning its sequence number.
    fn begin_ping(&mut self, now: f64) -> Option<u64> {
        if self.lost.is_none() && !self.pinging && self.heard > 0.0 && now - self.heard > QUIET_FOR
        {
            self.seq = self.seq.wrapping_add(1);
            self.pinging = true;
            Some(self.seq)
        } else {
            None
        }
    }

    /// Applies a ping result only if it matches the latest sequence number.
    fn finish_ping(&mut self, seq: u64, ok: bool, now: f64) -> PingOutcome {
        if seq != self.seq {
            return PingOutcome::Stale;
        }
        if ok {
            PingOutcome::Alive {
                recovered: self.heard_now(now),
            }
        } else {
            PingOutcome::Lost {
                changed: self.lose(now),
            }
        }
    }
}
/// How long a button (or what Enter does) has to have been there before a
/// press counts as meant for it.
const SETTLES: Duration = Duration::from_millis(400);
/// How tall a request's command or reason may be before it scrolls, so its
/// buttons stay in reach however long it is.
const ASK_TEXT_MAX: i32 = 96;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Now,
    Wifi,
    Map,
    Checks,
    Doctor,
    History,
}

impl Tab {
    const ALL: [Tab; 6] = [
        Tab::Now,
        Tab::Wifi,
        Tab::Map,
        Tab::Checks,
        Tab::Doctor,
        Tab::History,
    ];

    /// As `tablet toggle --tab` spells it.
    fn named(name: &str) -> Option<Tab> {
        match name {
            "now" => Some(Tab::Now),
            "wifi" => Some(Tab::Wifi),
            "map" => Some(Tab::Map),
            "checks" => Some(Tab::Checks),
            "doctor" => Some(Tab::Doctor),
            "history" => Some(Tab::History),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Tab::Now => "Now",
            Tab::Wifi => "Wi-Fi",
            Tab::Map => "Map",
            Tab::Checks => "Checks",
            Tab::Doctor => "Doctor",
            Tab::History => "History",
        }
    }
}

/// A line of text. It ellipsizes rather than widen the panel, but for the
/// small capitals, which are short and whose letter spacing GTK leaves out
/// when it measures an ellipsized line.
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

/// Wrapped text that scrolls when there is too much of it.
fn bounded(text: &str, classes: &[&str]) -> gtk::ScrolledWindow {
    let l = wrapped(text, classes);
    l.set_selectable(false);
    let sw = gtk::ScrolledWindow::new();
    sw.set_hscrollbar_policy(gtk::PolicyType::Never);
    sw.set_propagate_natural_height(true);
    sw.set_max_content_height(ASK_TEXT_MAX);
    sw.set_child(Some(&l));
    sw
}

/// The widget of that name under `root`.
fn named(root: &impl IsA<gtk::Widget>, name: &str) -> Option<gtk::Widget> {
    let mut child = root.as_ref().first_child();
    while let Some(c) = child {
        if c.widget_name() == name {
            return Some(c);
        }
        if let Some(found) = named(&c, name) {
            return Some(found);
        }
        child = c.next_sibling();
    }
    None
}

fn card(classes: &[&str]) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.add_css_class("card");
    for c in classes {
        b.add_css_class(c);
    }
    b
}

/// A row of a small uppercase label and something on the right.
fn heading(left: &str, right: &str) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.add_css_class("heading");
    let l = label(left, &["t-label"]);
    l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    l.set_hexpand(true);
    row.append(&l);
    if !right.is_empty() {
        row.append(&label(right, &["t-label"]));
    }
    row
}

/// A check line: a mark, the text, and a value on the right.
fn mark_row(ok: Option<bool>, text: &str, right: &str) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let (glyph, class) = match ok {
        Some(true) => (OK, "go"),
        Some(false) => (BAD, "stop"),
        None => (DOT, "dim"),
    };
    let m = label(glyph, &["mark", class]);
    m.set_ellipsize(gtk::pango::EllipsizeMode::None);
    m.set_valign(gtk::Align::Start);
    m.update_property(&[gtk::accessible::Property::Label(match ok {
        Some(true) => "ok",
        Some(false) => "failed",
        None => "note",
    })]);
    row.append(&m);
    let t = label(text, &[]);
    t.set_hexpand(true);
    t.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
    t.set_tooltip_text(Some(text));
    row.append(&t);
    if !right.is_empty() {
        let r = label(right, &["dim", "num"]);
        r.set_xalign(1.0);
        row.append(&r);
    }
    row
}

/// A probe: its whole target on one line, what is wrong with it under that.
fn probe_row(p: &tablet_core::checks::Probe, device: &str) -> gtk::Box {
    let around = p.bypasses(device);
    let b = gtk::Box::new(gtk::Orientation::Vertical, 0);
    let ms = if p.ok {
        format!("{} ms", p.ms)
    } else {
        String::new()
    };
    b.append(&mark_row(
        if around { None } else { Some(p.ok) },
        &p.target,
        &ms,
    ));
    let why = if around {
        Some(format!(
            "answered through {}, not {device}",
            p.via.as_deref().unwrap_or("another interface")
        ))
    } else if p.ok {
        None
    } else {
        Some(p.error.clone().unwrap_or_else(|| "no answer".into()))
    };
    if let Some(w) = why {
        let l = wrapped(&w, &["reason", if around { "caution" } else { "stop" }]);
        l.set_margin_start(20);
        b.append(&l);
    }
    b
}

fn phase_class(p: Phase) -> &'static str {
    match p {
        Phase::Held => "frost",
        Phase::Off => "idle",
        Phase::Starting | Phase::Reconnecting | Phase::SignIn => "caution",
        Phase::Stale | Phase::Failed | Phase::Dropped => "stop",
    }
}

/// The header's state for the lamp's: its color, and whether it is plain
/// (up, and not proven yet).
fn lamp_status(lamp: &str) -> (Status, bool) {
    match lamp {
        "held" => (Status::Frost, false),
        "lan-ok" | "wifi-ok" => (Status::Go, false),
        "unchecked" => (Status::Idle, true),
        "degraded" | "connecting" | "signin" | "asking" | "portal" => (Status::Caution, false),
        "stale" | "failed" | "dropped" | "broken" | "down" => (Status::Stop, false),
        _ => (Status::Idle, false),
    }
}

/// Sends a command the user gave and reports what it did, or why it could
/// not, in the notice line.
fn send_with(tx: &async_channel::Sender<Msg>, req: Request) {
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

/// Bytes in and out of a network device, from sysfs.
fn device_bytes(dev: &str) -> Option<(u64, u64)> {
    if dev.is_empty() || dev.contains('/') {
        return None;
    }
    let read = |what: &str| {
        std::fs::read_to_string(format!("/sys/class/net/{dev}/statistics/{what}"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()
    };
    Some((read("rx_bytes")?, read("tx_bytes")?))
}

/// A device's traffic, a second at a time, for the graph.
#[derive(Default)]
struct Traffic {
    last: Option<(u64, u64)>,
    /// (in, out) bytes a second, oldest first.
    rates: VecDeque<(f64, f64)>,
    /// When the last sample was, in Unix seconds.
    at: f64,
}

impl Traffic {
    fn sample(&mut self, now: (u64, u64)) {
        if let Some((rx, tx)) = self.last {
            let r = (
                now.0.saturating_sub(rx) as f64,
                now.1.saturating_sub(tx) as f64,
            );
            self.rates.push_back(r);
            while self.rates.len() > GRAPH_SECS {
                self.rates.pop_front();
            }
        }
        self.last = Some(now);
        self.at = tablet_core::now();
    }

    /// The busiest second.
    fn peak(&self) -> f64 {
        self.rates
            .iter()
            .map(|(i, o)| i.max(*o))
            .fold(0.0, f64::max)
    }

    fn latest(&self) -> (f64, f64) {
        self.rates.back().copied().unwrap_or((0.0, 0.0))
    }
}

type Graphs = Rc<RefCell<HashMap<String, Traffic>>>;

/// A label whose text follows the clock (durations, "checked 40s ago").
struct Ticker {
    label: gtk::Label,
    text: Box<dyn Fn(f64) -> String>,
}

pub struct Board {
    /// The window, how it opens and closes, and its timers.
    drawer: Rc<Drawer>,
    tx: async_channel::Sender<Msg>,
    snap: RefCell<Option<Snapshot>>,
    cfg: RefCell<Config>,
    tab: Cell<Tab>,
    /// What the content was last built from, so it is rebuilt only when
    /// something shown changed.
    built: RefCell<String>,

    header: Header,
    notice: Notice,
    footer: Footer,
    /// Daemon liveness and quiet-period ping state.
    live: Cell<Liveness>,
    /// You are moving with Tab, so Enter is the focused button's.
    tabbing: Cell<bool>,
    /// A rebuild took the focused button away: Enter is nobody's until you
    /// move again.
    unfocused: Cell<bool>,
    /// The profile whose reconnect was pressed once and takes a second press.
    again: RefCell<Again>,
    /// When that first press was.
    first_press: Cell<Option<Instant>>,
    /// Since when each button (and what Enter does) has been there.
    since: RefCell<HashMap<String, Instant>>,
    /// The buttons there are.
    drawn: RefCell<HashSet<String>>,
    ask: gtk::Box,
    built_ask: RefCell<String>,
    ask_tickers: RefCell<Vec<Ticker>>,
    tabs: Tabs<Tab>,
    content: gtk::Box,
    tickers: RefCell<Vec<Ticker>>,
    graphs: Graphs,
    areas: RefCell<Vec<gtk::DrawingArea>>,
    wifi_filter: RefCell<String>,
    wifi_selected: RefCell<Option<String>>,
    wifi_hidden_open: Cell<bool>,
    wifi_list: RefCell<Option<gtk::Box>>,
    wifi_radio: RefCell<Option<gtk::Button>>,
    wifi_filter_entry: RefCell<Option<gtk::SearchEntry>>,
    wifi_pw: RefCell<Option<gtk::PasswordEntry>>,
    wifi_focus_form: Cell<bool>,
    egress_ip: RefCell<Option<String>>,
    egress_pending: Cell<bool>,
}

impl Board {
    /// `shot` is screenshot mode: a plain window, alone, with no daemon.
    pub fn new(app: &gtk::Application, tx: async_channel::Sender<Msg>, shot: bool) -> Rc<Board> {
        let (cfg, _) = Config::load();

        let header = Header::new("TABLET");
        let notice = Notice::new();

        let ask = gtk::Box::new(gtk::Orientation::Vertical, 8);
        ask.set_visible(false);

        let tabs = Tabs::new(&Tab::ALL.map(|t| (t, t.label())), false);

        let content = gtk::Box::new(gtk::Orientation::Vertical, 10);
        let scroll = gtk::ScrolledWindow::new();
        scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
        scroll.set_propagate_natural_height(true);
        scroll.set_child(Some(&content));

        let footer = Footer::new();
        let panel = gtk::Box::new(gtk::Orientation::Vertical, 12);
        panel.add_css_class("panel");
        panel.append(&header.root);
        panel.append(notice.widget());
        panel.append(&ask);
        panel.append(tabs.widget());
        panel.append(&scroll);
        panel.append(footer.widget());
        let drawer = Drawer::new(
            app,
            &panel,
            Options {
                layer: !shot && drawer::layer_shell_available(),
                // A plain window the panel is centered in.
                plain_size: (cfg.drawer.width as i32 + 120, 1000),
                join_drawers: !shot,
                width: cfg.drawer.width,
                max_height: cfg.drawer.max_height,
                gap: cfg.drawer.gap,
                ..Options::new("tablet", "Tablet")
            },
        );
        if !shot {
            // The daemon hears whether the drawer is open, again after it
            // comes back.
            let tx = tx.clone();
            drawer.set_presence(Presence::new(move |visible| {
                let ok = tablet_core::protocol::request(&Request::BoardVisible { visible })
                    .is_ok_and(|r| r.ok);
                if visible && ok {
                    let _ = tx.send_blocking(Msg::Alive);
                }
            }));
            drawer.enable_idle_exit(app, IDLE_EXIT, || true);
        }
        let d = Rc::new(Board {
            drawer,
            tx,
            snap: RefCell::new(None),
            cfg: RefCell::new(cfg),
            tab: Cell::new(Tab::Now),
            built: RefCell::new(String::new()),
            header,
            notice,
            footer,
            live: Cell::new(Liveness::default()),
            tabbing: Cell::new(false),
            unfocused: Cell::new(false),
            again: RefCell::new(Again::default()),
            first_press: Cell::new(None),
            since: RefCell::new(HashMap::new()),
            drawn: RefCell::new(HashSet::new()),
            ask,
            built_ask: RefCell::new(String::new()),
            ask_tickers: RefCell::new(vec![]),
            tabs,
            content,
            tickers: RefCell::new(vec![]),
            graphs: Rc::new(RefCell::new(HashMap::new())),
            areas: RefCell::new(vec![]),
            wifi_filter: RefCell::new(String::new()),
            wifi_selected: RefCell::new(None),
            wifi_hidden_open: Cell::new(false),
            wifi_list: RefCell::new(None),
            wifi_radio: RefCell::new(None),
            wifi_filter_entry: RefCell::new(None),
            wifi_pw: RefCell::new(None),
            wifi_focus_form: Cell::new(false),
            egress_ip: RefCell::new(None),
            egress_pending: Cell::new(false),
        });
        d.connect();
        d
    }

    fn connect(self: &Rc<Self>) {
        let w = Rc::downgrade(self);
        self.tabs.connect_selected(move |tab| {
            if let Some(d) = w.upgrade() {
                d.set_tab(tab);
            }
        });
        // The shared keyboard: chords and a held letter's repeats never
        // reach the board.
        let w = Rc::downgrade(self);
        keys::attach(self.drawer.window(), move |p| match w.upgrade() {
            Some(d) => d.key(p),
            None => glib::Propagation::Proceed,
        });
        // The clocks, the traffic and the graphs move only while it is open.
        let w = Rc::downgrade(self);
        self.drawer.every(Duration::from_secs(1), move || {
            if let Some(d) = w.upgrade() {
                d.tick();
            }
        });
        // What one open was about is forgotten when it closes.
        let w = Rc::downgrade(self);
        self.drawer.on_close(move |_| {
            if let Some(d) = w.upgrade() {
                d.tabbing.set(false);
                d.unfocused.set(false);
                d.again.borrow_mut().reset();
                d.since.borrow_mut().clear();
                // Clear revealed egress IP and transient Wi-Fi prompts on close.
                d.egress_ip.borrow_mut().take();
                d.egress_pending.set(false);
                d.wifi_selected.borrow_mut().take();
                d.wifi_hidden_open.set(false);
                d.wifi_list.borrow_mut().take();
                d.wifi_radio.borrow_mut().take();
                d.wifi_filter_entry.borrow_mut().take();
                d.wifi_pw.borrow_mut().take();
                d.wifi_focus_form.set(false);
            }
        });
    }

    pub fn drawer(&self) -> &Rc<Drawer> {
        &self.drawer
    }

    pub fn handle(self: &Rc<Self>, msg: Msg) {
        match msg {
            Msg::OtherDrawerOpened => {
                self.drawer.close(Close::OtherDrawer);
            }
            Msg::Event(Event::Snapshot { snapshot }) => {
                *self.snap.borrow_mut() = Some(*snapshot);
                let mut l = self.live.get();
                let recovered = l.heard_now(tablet_core::now());
                self.live.set(l);
                if recovered {
                    self.invalidate_all();
                }
                if self.drawer.is_open() {
                    self.render();
                }
            }
            Msg::Up => {
                let mut l = self.live.get();
                l.reconnected();
                self.live.set(l);
                self.drawer.reconnected();
            }
            Msg::Alive => {
                let mut l = self.live.get();
                let recovered = l.heard_now(tablet_core::now());
                self.live.set(l);
                if recovered {
                    self.invalidate_all();
                    if self.drawer.is_open() {
                        self.render();
                    }
                }
            }
            Msg::Pong { seq, ok } => {
                let mut l = self.live.get();
                let outcome = l.finish_ping(seq, ok, tablet_core::now());
                self.live.set(l);
                match outcome {
                    PingOutcome::Stale => {}
                    PingOutcome::Alive { recovered } => {
                        if recovered {
                            self.invalidate_all();
                            if self.drawer.is_open() {
                                self.render();
                            }
                        }
                    }
                    PingOutcome::Lost { changed } => {
                        if changed {
                            self.invalidate_all();
                            if self.drawer.is_open() {
                                self.render();
                            }
                        }
                    }
                }
            }
            Msg::Lost => self.lose(),
            Msg::Event(Event::Show { anchor, tab }) => self.show(anchor, tab),
            Msg::Event(Event::Toggle { anchor, tab }) => {
                // The same tab, or none named: open or close. Another tab:
                // switch to it.
                let same = tab
                    .as_deref()
                    .and_then(Tab::named)
                    .is_none_or(|t| t == self.tab.get());
                match self.drawer.toggle(same) {
                    ToggleAction::Hide => {
                        self.drawer.close(Close::Asked);
                    }
                    ToggleAction::Open | ToggleAction::Switch => self.show(anchor, tab),
                    ToggleAction::Ignore => {}
                }
            }
            Msg::Event(Event::Hide) => {
                self.drawer.close(Close::Asked);
            }
            // Exits, leaving nothing behind in the compositor.
            Msg::Event(Event::Quit) => self.drawer.exit(0),
            Msg::Config => {
                // A broken config leaves the last one that worked.
                if let Ok(cfg) = Config::read() {
                    let cfg = cfg.unwrap_or_default();
                    bar_anchor::look::set_font(cfg.theme.font.as_deref());
                    self.drawer.set_geometry(
                        cfg.drawer.width,
                        cfg.drawer.max_height,
                        cfg.drawer.gap,
                    );
                    *self.cfg.borrow_mut() = cfg;
                }
                self.invalidate_all();
                if self.drawer.is_open() {
                    self.render();
                }
            }
            Msg::Error(e) => self.flash(&e, true),
            Msg::Said(m) => self.flash(&m, false),
            Msg::Egress(ip) => {
                if !self.drawer.is_open() || !self.egress_pending.get() {
                    return;
                }
                self.egress_pending.set(false);
                *self.egress_ip.borrow_mut() = Some(ip);
                self.built.borrow_mut().clear();
                self.render();
            }
            Msg::EgressFailed(e) => {
                self.egress_pending.set(false);
                if self.drawer.is_open() {
                    self.flash(&e, true);
                }
            }
        }
    }

    pub(crate) fn tx(&self) -> &async_channel::Sender<Msg> {
        &self.tx
    }

    pub(crate) fn wifi_filter(&self) -> String {
        self.wifi_filter.borrow().clone()
    }

    pub(crate) fn set_wifi_filter_raw(&self, text: String) {
        *self.wifi_filter.borrow_mut() = text;
    }

    pub(crate) fn wifi_selected(&self) -> Option<String> {
        self.wifi_selected.borrow().clone()
    }

    fn invalidate_all(&self) {
        self.built.borrow_mut().clear();
        self.built_ask.borrow_mut().clear();
    }

    pub(crate) fn clear_wifi_selected_quiet(&self) {
        self.wifi_selected.borrow_mut().take();
    }

    pub(crate) fn set_wifi_selected(self: &Rc<Self>, ssid: Option<String>) {
        if ssid.is_some() {
            self.wifi_hidden_open.set(false);
        }
        self.wifi_focus_form.set(ssid.is_some());
        *self.wifi_selected.borrow_mut() = ssid;
        self.built.borrow_mut().clear();
        self.render();
    }

    pub(crate) fn wifi_hidden_open(&self) -> bool {
        self.wifi_hidden_open.get()
    }

    pub(crate) fn toggle_hidden_wifi(self: &Rc<Self>) {
        let open = !self.wifi_hidden_open.get();
        if open {
            self.wifi_selected.borrow_mut().take();
        }
        self.wifi_hidden_open.set(open);
        self.wifi_focus_form.set(open);
        self.built.borrow_mut().clear();
        self.render();
    }

    pub(crate) fn take_wifi_focus_form(&self) -> bool {
        self.wifi_focus_form.replace(false)
    }

    pub(crate) fn set_wifi_pw(&self, pw: Option<gtk::PasswordEntry>) {
        *self.wifi_pw.borrow_mut() = pw;
    }

    pub(crate) fn open_wifi_tab(self: &Rc<Self>) {
        self.set_tab(Tab::Wifi);
    }

    pub(crate) fn egress_ip(&self) -> Option<String> {
        self.egress_ip.borrow().clone()
    }

    pub(crate) fn current_snap(&self) -> Option<Snapshot> {
        self.snap.borrow().clone()
    }

    pub(crate) fn set_wifi_widgets(
        &self,
        list: gtk::Box,
        radio: gtk::Button,
        filter: gtk::SearchEntry,
    ) {
        *self.wifi_list.borrow_mut() = Some(list);
        *self.wifi_radio.borrow_mut() = Some(radio);
        *self.wifi_filter_entry.borrow_mut() = Some(filter);
    }

    fn wifi_form_active_in_ui(&self) -> bool {
        let has_text = self
            .wifi_pw
            .borrow()
            .as_ref()
            .is_some_and(|pw| !pw.text().is_empty());
        let focus_in_list = self.wifi_list.borrow().as_ref().is_some_and(|lb| {
            gtk::prelude::GtkWindowExt::focus(self.drawer.window())
                .is_some_and(|w| w.is_ancestor(lb) || &w == lb.upcast_ref::<gtk::Widget>())
        });
        has_text || focus_in_list
    }

    fn focus_in_filter(&self) -> bool {
        self.wifi_filter_entry.borrow().as_ref().is_some_and(|fe| {
            gtk::prelude::GtkWindowExt::focus(self.drawer.window())
                .is_some_and(|w| w.is_ancestor(fe) || &w == fe.upcast_ref::<gtk::Widget>())
        })
    }

    pub(crate) fn wifi_list_widget(&self) -> Option<gtk::Box> {
        self.wifi_list.borrow().clone()
    }

    pub(crate) fn wifi_radio_widget(&self) -> Option<gtk::Button> {
        self.wifi_radio.borrow().clone()
    }

    pub(crate) fn toggle_egress_reveal(self: &Rc<Self>) {
        if self.egress_ip.borrow().is_some() || self.egress_pending.get() {
            self.egress_ip.borrow_mut().take();
            self.egress_pending.set(false);
            self.built.borrow_mut().clear();
            self.render();
            return;
        }
        self.egress_pending.set(true);
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let msg = match tablet_core::protocol::request(&Request::RevealEgress) {
                Ok(r) => match (r.egress_ip, r.error) {
                    (Some(ip), _) => Msg::Egress(ip),
                    (None, Some(e)) => Msg::EgressFailed(e),
                    _ => Msg::EgressFailed("no egress IP returned".into()),
                },
                Err(e) => Msg::EgressFailed(format!("{e:#}")),
            };
            let _ = tx.send_blocking(msg);
        });
    }

    fn send(&self, req: Request) {
        send_with(&self.tx, req);
    }

    /// Draws the panel for `snap` on `tab` into a PNG, then quits.
    pub fn shoot(
        self: &Rc<Self>,
        out: String,
        snap: Option<Snapshot>,
        tab: Option<String>,
        app: gtk::Application,
    ) {
        *self.snap.borrow_mut() = snap;
        self.show(None, Some(tab.unwrap_or_else(|| "now".into())));
        self.drawer
            .shoot(out.into(), Duration::from_millis(1200), app);
    }

    /// Says what a command did, or why it could not, in the notice line. A
    /// first press waiting for its second is forgotten.
    fn flash(&self, text: &str, error: bool) {
        self.again.borrow_mut().reset();
        let (tone, lasts) = if error {
            (Tone::Error, ERROR_FOR)
        } else {
            (Tone::Info, NOTICE_FOR)
        };
        self.notice.flash(text, tone, lasts);
    }

    /// There is no daemon behind this any more. What is shown stays, as what
    /// it is: the last there was.
    fn lose(self: &Rc<Self>) {
        let mut l = self.live.get();
        let changed = l.lose(tablet_core::now());
        self.live.set(l);
        if changed {
            self.invalidate_all();
            if self.drawer.is_open() {
                self.render();
            }
        }
    }

    /// The notice line: a command's message while it lasts, else no daemon,
    /// else a broken config or openvpn3.
    fn render_notice(&self) {
        let (config, broken) = self
            .snap
            .borrow()
            .as_ref()
            .map(|s| {
                let held = s.profiles.iter().any(|p| p.phase == Phase::Held);
                (
                    s.config_error.clone(),
                    (held && s.doctor.broken()).then(|| s.doctor.summary()),
                )
            })
            .unwrap_or_default();
        let offline = self.live.get().lost.map(|at| {
            format!(
                "The Tablet daemon is not answering. This is from {}.",
                when(at, tablet_core::now())
            )
        });
        self.notice.set_offline(offline.as_deref());
        let standing = match (config, broken) {
            (Some(e), _) => Some(format!(
                "Config problem, using the last one that worked: {e}"
            )),
            (None, Some(b)) => Some(format!(
                "This tunnel goes on, but a new one would not start: {b}"
            )),
            (None, None) => None,
        };
        self.notice
            .set_standing(standing.as_deref().map(|t| (t, Tone::Error)));
    }

    /// A key, after bar-anchor's keyboard took out chords and a held
    /// letter's repeats. Esc closes, Tab, Shift+Tab and 1-6 switch tabs,
    /// the arrows move among the buttons (Enter is then the focused one's),
    /// and the letters are Tablet's own.
    fn key(self: &Rc<Self>, p: Press) -> glib::Propagation {
        let nav = p.nav(NavKeys {
            tabs: self.tabs.count(),
            ..NavKeys::default()
        });
        if let Some(nav) = nav {
            let to = match nav {
                Nav::Close | Nav::Back => {
                    self.drawer.close(Close::Escape);
                    None
                }
                Nav::Tab(i) => self.tabs.nth(i),
                Nav::NextTab => self.tabs.step(1),
                Nav::PrevTab => self.tabs.step(-1),
                Nav::Filter => None,
            };
            if let Some(t) = to {
                self.set_tab(t);
            }
            return glib::Propagation::Stop;
        }
        // While typing in any entry, let GTK keep Return, BackSpace/Delete repeats, and arrows.
        if p.in_entry {
            return glib::Propagation::Proceed;
        }
        if matches!(
            p.key,
            gdk::Key::Up | gdk::Key::Down | gdk::Key::Left | gdk::Key::Right
        ) {
            self.tabbing.set(true);
            self.unfocused.set(false);
            return glib::Propagation::Proceed;
        }
        // Held down it repeats, and acts once.
        if !p.fresh {
            return glib::Propagation::Stop;
        }
        let Some(s) = self.snap.borrow().clone() else {
            return glib::Propagation::Proceed;
        };
        let live = self.live.get().lost.is_none();
        match p.key {
            gdk::Key::Return | gdk::Key::KP_Enter => {
                let on_button = self.tabbing.get()
                    && gtk::prelude::GtkWindowExt::focus(self.drawer.window())
                        .is_some_and(|w| w.is::<gtk::Button>());
                if on_button {
                    return glib::Propagation::Proceed;
                }
                let wifi_form = self.tab.get() == Tab::Wifi
                    && (self.wifi_hidden_open.get() || self.wifi_selected.borrow().is_some());
                if live
                    && !wifi_form
                    && !self.unfocused.get()
                    && let Some(a) = view::primary(&s)
                    && self.settled(&primary_name(&a))
                {
                    self.send(a.request);
                }
            }
            gdk::Key::n if live => {
                if let Some(a) = s.asks.iter().find(|a| !a.accepted)
                    && self.settled(&format!("ask:{}:no", a.id))
                {
                    self.send(Request::Answer {
                        id: a.id,
                        connect: false,
                    });
                }
            }
            gdk::Key::r if live => self.reconnect_key(&s),
            gdk::Key::k if live => self.check(None),
            gdk::Key::w => self.set_tab(Tab::Wifi),
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    }

    /// `r`: reconnects what is in trouble at once, and a tunnel that works
    /// with a second press.
    fn reconnect_key(self: &Rc<Self>, s: &Snapshot) {
        let Some((name, ask_first)) = view::reconnect_key(s) else {
            return;
        };
        if ask_first && !self.pressed_again(&name, "Press r again") {
            return;
        }
        self.send(Request::Reconnect {
            profile: Some(name),
        });
    }

    /// Whether reconnecting a tunnel that works was asked for twice. Asks for
    /// the second time when not.
    fn pressed_again(self: &Rc<Self>, name: &str, how: &str) -> bool {
        let now = Instant::now();
        if self.again.borrow_mut().press(name, now) {
            return true;
        }
        self.first_press.set(Some(now));
        self.notice.flash(
            &format!("{how} to reconnect {name}"),
            Tone::Info,
            NOTICE_FOR,
        );
        false
    }

    /// The press before this one was so short ago that they are one.
    fn just_pressed(&self, name: &str) -> bool {
        let now = Instant::now();
        self.again.borrow().armed(now) == Some(name)
            && self
                .first_press
                .get()
                .is_some_and(|at| now.saturating_duration_since(at) < SETTLES)
    }

    /// Notes what is on offer now. What was not a moment ago is not meant by
    /// a press that was on its way when it came.
    fn offer(&self, name: &str) {
        self.since
            .borrow_mut()
            .entry(name.to_string())
            .or_insert_with(Instant::now);
    }

    /// `name` has been on offer long enough to be what a press was for.
    fn settled(&self, name: &str) -> bool {
        self.since
            .borrow()
            .get(name)
            .is_some_and(|at| at.elapsed() >= SETTLES)
    }

    fn check(self: &Rc<Self>, profile: Option<String>) {
        self.flash("checking\u{2026}", false);
        // The reply is the snapshot, which arrives on its own; only an
        // error needs saying.
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let msg = match tablet_core::protocol::request(&Request::Check { profile }) {
                Ok(r) => match r.error {
                    Some(e) => Msg::Error(e),
                    None => Msg::Said("checked".into()),
                },
                Err(e) => Msg::Error(format!("{e:#}")),
            };
            let _ = tx.send_blocking(msg);
        });
    }

    fn set_tab(self: &Rc<Self>, tab: Tab) {
        self.tabs.select(tab);
        if self.tab.replace(tab) != tab {
            self.built.borrow_mut().clear();
            self.render();
        }
    }

    fn show(self: &Rc<Self>, anchor: Option<Anchor>, tab: Option<String>) {
        let asked = tab.as_deref().and_then(Tab::named);
        let me = self.clone();
        self.drawer.open(anchor, move |opening| {
            match opening {
                // Open on the tab that was asked for, else on what needs you:
                // openvpn3's health when it is broken, else Now.
                Opening::Fresh => {
                    let broken = me
                        .snap
                        .borrow()
                        .as_ref()
                        .is_some_and(|s| s.lamp == "broken");
                    me.tab
                        .set(asked.unwrap_or(if broken { Tab::Doctor } else { Tab::Now }));
                    me.invalidate_all();
                    // A minute with a hole in it is not a minute.
                    let now = tablet_core::now();
                    me.graphs.borrow_mut().retain(|_, t| now - t.at < 5.0);
                }
                // Open already: on the tab asked for, if any.
                Opening::Again => {
                    if let Some(t) = asked
                        && me.tab.replace(t) != t
                    {
                        me.built.borrow_mut().clear();
                    }
                }
            }
            let mut l = me.live.get();
            l.opened(tablet_core::now());
            me.live.set(l);
            me.render();
        });
    }

    /// Every second while open: samples the tunnels' traffic, redraws the
    /// graphs and moves the clocks.
    fn tick(self: &Rc<Self>) {
        let mut l = self.live.get();
        if let Some(seq) = l.begin_ping(tablet_core::now()) {
            self.live.set(l);
            let tx = self.tx.clone();
            std::thread::spawn(move || {
                let ok =
                    tablet_core::protocol::request_within(&Request::Ping, Duration::from_secs(5))
                        .is_ok_and(|r| r.ok);
                let _ = tx.send_blocking(Msg::Pong { seq, ok });
            });
        }
        let devices: Vec<String> = self
            .snap
            .borrow()
            .as_ref()
            .map(|s| {
                s.profiles
                    .iter()
                    .filter_map(|p| p.session.as_ref().map(|x| x.device.clone()))
                    .filter(|d| !d.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        {
            let mut g = self.graphs.borrow_mut();
            for dev in &devices {
                if let Some(b) = device_bytes(dev) {
                    g.entry(dev.clone()).or_default().sample(b);
                }
            }
        }
        for a in self.areas.borrow().iter() {
            a.queue_draw();
        }
        // The clocks stop with the daemon.
        let now = self.live.get().lost.unwrap_or_else(tablet_core::now);
        for t in self
            .ask_tickers
            .borrow()
            .iter()
            .chain(self.tickers.borrow().iter())
        {
            t.label.set_label(&(t.text)(now));
        }
    }

    fn render(self: &Rc<Self>) {
        let Some(s) = self.snap.borrow().clone() else {
            return;
        };
        self.render_header(&s);
        self.render_notice();
        let primary = view::primary(&s).map(|a| primary_name(&a));
        self.since
            .borrow_mut()
            .retain(|n, _| !n.starts_with(PRIMARY) || Some(n) == primary.as_ref());
        if let Some(n) = &primary {
            self.offer(n);
        }
        self.tabs.select(self.tab.get());
        self.tabs.set_badge(Tab::Doctor, None, s.doctor.broken());
        // Always keep agent requests up to date even while a Wi-Fi form or
        // filter entry is active so requests are never hidden behind a form.
        let ask_sig = serde_json::to_string(&s.asks).unwrap_or_default();
        let mut ask_changed = false;
        if *self.built_ask.borrow() != ask_sig {
            ask_changed = true;
            *self.built_ask.borrow_mut() = ask_sig;
            let focused_ask = gtk::prelude::GtkWindowExt::focus(self.drawer.window())
                .map(|w| w.widget_name().to_string())
                .filter(|n| n.starts_with("ask:"));
            self.ask_tickers.borrow_mut().clear();
            self.drawn.borrow_mut().retain(|n| !n.starts_with("ask:"));
            self.render_ask(&s);
            if let Some(name) = focused_ask {
                let same = named(&self.ask, &name);
                if same.is_none_or(|w| !w.grab_focus()) {
                    gtk::prelude::GtkWindowExt::set_focus(
                        self.drawer.window(),
                        None::<&gtk::Widget>,
                    );
                    self.unfocused.set(true);
                }
            }
            let drawn = self.drawn.borrow();
            self.since
                .borrow_mut()
                .retain(|n, _| n.starts_with(PRIMARY) || drawn.contains(n));
        }

        // Rebuild only when something shown changed: rebuilding resets
        // hover and focus. On Wi-Fi, keep active form inputs intact and
        // refresh the scan list in place when only the filter has focus.
        let sig = signature(&s, self.tab.get());
        let mut dropped_focused_form = false;
        if self.tab.get() == Tab::Wifi && !self.built.borrow().is_empty() {
            let sel = self.wifi_selected();
            if let Some(sel) = sel {
                let now_connected = s
                    .network
                    .wifi
                    .networks
                    .iter()
                    .any(|n| n.ssid == sel && n.connected);
                let in_scan = s.network.wifi.networks.iter().any(|n| n.ssid == sel);
                let active = self.wifi_form_active_in_ui();
                if now_connected || (!in_scan && !active) {
                    self.wifi_selected.borrow_mut().take();
                    self.wifi_pw.borrow_mut().take();
                    if active {
                        dropped_focused_form = true;
                        gtk::prelude::GtkWindowExt::set_focus(
                            self.drawer.window(),
                            None::<&gtk::Widget>,
                        );
                        self.unfocused.set(true);
                    }
                    self.built.borrow_mut().clear();
                }
            }
            if self.wifi_hidden_open.get() || self.wifi_selected.borrow().is_some() {
                if ask_changed {
                    self.tick();
                }
                return;
            }
            if !dropped_focused_form && self.focus_in_filter() {
                if *self.built.borrow() != sig
                    && s.network.wifi.backend != "none"
                    && self.wifi_list.borrow().is_some()
                {
                    *self.built.borrow_mut() = sig;
                    crate::views::refresh_wifi_in_place(self, &s);
                    self.tick();
                    return;
                } else if *self.built.borrow() == sig {
                    if ask_changed {
                        self.tick();
                    }
                    return;
                }
            }
        }
        if *self.built.borrow() == sig {
            if ask_changed {
                self.tick();
            }
            return;
        }
        *self.built.borrow_mut() = sig;
        let focus_w = gtk::prelude::GtkWindowExt::focus(self.drawer.window());
        let had_content_focus = focus_w
            .as_ref()
            .is_some_and(|w| w.is_ancestor(&self.content) || w == &self.content);
        let focused = focus_w
            .map(|w| w.widget_name().to_string())
            .filter(|n| n.contains(':') && !n.starts_with("ask:"));
        self.tickers.borrow_mut().clear();
        self.areas.borrow_mut().clear();
        self.wifi_list.borrow_mut().take();
        self.wifi_radio.borrow_mut().take();
        self.wifi_filter_entry.borrow_mut().take();
        self.wifi_pw.borrow_mut().take();
        self.drawn.borrow_mut().retain(|n| n.starts_with("ask:"));
        if had_content_focus {
            // Clear focus before clearing children so GTK4 cannot keep a removed GtkText
            // or auto-move focus onto a neighbor during unparenting.
            gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
        }
        clear(&self.content);
        match self.tab.get() {
            Tab::Now => self.render_now(&s),
            Tab::Wifi => crate::views::render_wifi(self, &self.content, &s),
            Tab::Map => crate::views::render_map(self, &self.content, &s, &self.cfg.borrow()),
            Tab::Checks => self.render_checks(&s),
            Tab::Doctor => self.render_doctor(&s),
            Tab::History => self.render_history(&s),
        }
        let now_in_editable =
            gtk::prelude::GtkWindowExt::focus(self.drawer.window()).is_some_and(|w| {
                w.is_ancestor(&self.content)
                    && (w.is::<gtk::Editable>()
                        || w.ancestor(gtk::Editable::static_type()).is_some())
            });
        if dropped_focused_form {
            gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
            self.unfocused.set(true);
        } else if let Some(name) = focused {
            // Back on the same button, or on none: never on its neighbor.
            if !now_in_editable {
                let same = named(&self.content, &name).or_else(|| named(&self.ask, &name));
                if same.is_none_or(|w| !w.grab_focus()) {
                    gtk::prelude::GtkWindowExt::set_focus(
                        self.drawer.window(),
                        None::<&gtk::Widget>,
                    );
                    self.unfocused.set(true);
                }
            }
        } else if had_content_focus && !now_in_editable {
            gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
            self.unfocused.set(true);
        }
        {
            let drawn = self.drawn.borrow();
            self.since
                .borrow_mut()
                .retain(|n, _| n.starts_with(PRIMARY) || drawn.contains(n));
        }
        self.tick();
    }

    fn render_header(&self, s: &Snapshot) {
        let ((status, plain), chip) = match self.live.get().lost {
            Some(_) => ((Status::Idle, false), "offline".to_string()),
            None => (lamp_status(&s.lamp), view::chip(s)),
        };
        self.header.set_tone(status, &chip);
        for w in [&self.header.lamp, &self.header.chip] {
            if plain {
                w.add_css_class("plain");
            } else {
                w.remove_css_class("plain");
            }
        }
        let mut sub = view::subtitle(s);
        if self.cfg.borrow().drawer.addresses
            && let Some(server) = view::subject(s)
                .and_then(|p| p.session.as_ref())
                .map(|x| x.server.as_str())
                .filter(|x| !x.is_empty())
        {
            sub.push_str(&format!(" \u{b7} {server}"));
        }
        self.header.set_sub(&sub);
        // As a sentence that wraps: with a request waiting, the keys are
        // more than one line of the panel, and hints would cut each one.
        let hints = match self.live.get().lost {
            Some(_) => vec![("1-6", "tabs"), ("Esc", "close")],
            None => view::hints(s),
        };
        self.footer.set_text(&keys::hints(&hints));
    }

    fn render_ask(self: &Rc<Self>, s: &Snapshot) {
        clear(&self.ask);
        self.ask.set_visible(!s.asks.is_empty());
        for a in s.asks.iter().filter(|a| a.accepted) {
            let who = if a.requester.is_empty() {
                "an agent"
            } else {
                &a.requester
            };
            self.ask.append(&wrapped(
                &format!("{who} is waiting for {}", a.profile),
                &["dim"],
            ));
        }
        let waiting: Vec<_> = s.asks.iter().filter(|a| !a.accepted).collect();
        let Some(a) = waiting.first() else {
            return;
        };
        let c = card(&["ask"]);
        let row = heading("AGENT ASKING", "");
        let elapsed = label("", &["t-label"]);
        let at = a.at;
        row.append(&elapsed);
        self.ask_tickers.borrow_mut().push(Ticker {
            label: elapsed,
            text: Box::new(move |now| span(now - at)),
        });
        c.append(&row);
        let who = if a.requester.is_empty() {
            "An agent"
        } else {
            &a.requester
        };
        c.append(&wrapped(&format!("{who} wants {}", a.profile), &["title"]));
        if !a.command.is_empty() {
            c.append(&bounded(&format!("$ {}", a.command), &["mono"]));
        }
        if !a.cwd.is_empty() {
            let cwd = label(&format!("in {}", tilde(&a.cwd)), &["dim"]);
            cwd.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            cwd.set_tooltip_text(Some(&a.cwd));
            c.append(&cwd);
        }
        if !a.reason.is_empty() {
            c.append(&bounded(
                &format!(
                    "\u{201c}{}\u{201d} (the agent's reason, unverified)",
                    a.reason
                ),
                &["dim"],
            ));
        }
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        btns.add_css_class("actions");
        let id = a.id;
        btns.append(&self.button(
            &format!("ask:{id}:yes"),
            &view::Button {
                label: format!("Connect {}", a.profile),
                act: Act::Send(Request::Answer { id, connect: true }),
                primary: true,
                enabled: true,
                confirm: false,
            },
        ));
        btns.append(&self.button(
            &format!("ask:{id}:no"),
            &view::Button {
                label: "Not now".into(),
                act: Act::Send(Request::Answer { id, connect: false }),
                primary: false,
                enabled: true,
                confirm: false,
            },
        ));
        c.append(&btns);
        for more in waiting.iter().skip(1).take(3) {
            let who = if more.requester.is_empty() {
                "an agent"
            } else {
                &more.requester
            };
            c.append(&label(
                &format!("then {who} wants {}", more.profile),
                &["dim"],
            ));
        }
        if waiting.len() > 4 {
            c.append(&label(&format!("and {} more", waiting.len() - 4), &["dim"]));
        }
        self.ask.append(&c);
    }

    /// A button of the view. `name` tells it apart across rebuilds, so the
    /// focus stays on it.
    fn button(self: &Rc<Self>, name: &str, b: &view::Button) -> gtk::Button {
        let w = gtk::Button::with_label(&b.label);
        w.set_widget_name(name);
        w.set_focus_on_click(false);
        w.set_sensitive(b.enabled && self.live.get().lost.is_none());
        if b.primary {
            w.add_css_class("primary");
        }
        self.drawn.borrow_mut().insert(name.to_string());
        self.offer(name);
        let me = Rc::downgrade(self);
        let act = b.act.clone();
        let confirm = b.confirm;
        let name = name.to_string();
        w.connect_clicked(move |w| {
            let Some(d) = me.upgrade() else { return };
            // The second click of two, on what the first one brought here.
            if !d.settled(&name) {
                return;
            }
            match &act {
                // A double click is one press.
                Act::Send(Request::Reconnect { profile: Some(p) })
                    if confirm && (d.just_pressed(p) || !d.pressed_again(p, "Press again")) => {}
                Act::Send(req) => d.send(req.clone()),
                Act::Check(p) => d.check(Some(p.clone())),
                Act::Copy(text) => {
                    w.clipboard().set_text(text);
                    d.flash(&format!("Copied: {text}"), false);
                }
            }
        });
        w
    }

    fn plain_button(self: &Rc<Self>, name: &str, text: &str, req: Request) -> gtk::Button {
        self.button(
            name,
            &view::Button {
                label: text.into(),
                act: Act::Send(req),
                primary: false,
                enabled: true,
                confirm: false,
            },
        )
    }

    /// A profile's row of buttons, or `None` when it has none.
    fn profile_buttons(self: &Rc<Self>, s: &Snapshot, p: &ProfileView) -> Option<gtk::Box> {
        let terminal = !self.cfg.borrow().doctor.terminal.trim().is_empty();
        let primary = view::primary(s);
        let list = view::buttons(p, primary.as_ref(), terminal);
        if list.is_empty() {
            return None;
        }
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        row.add_css_class("actions");
        for b in &list {
            // By what it does: its label changes while it does it.
            let what = match &b.act {
                Act::Send(Request::Disconnect { .. }) => "end",
                Act::Send(Request::Reconnect { .. }) => "reconnect",
                Act::Check(_) => "check",
                Act::Copy(_) => "copy",
                Act::Send(_) => b.label.as_str(),
            };
            row.append(&self.button(&format!("{}:{what}", p.name), b));
        }
        Some(row)
    }

    fn render_now(self: &Rc<Self>, s: &Snapshot) {
        if let Some(pc) = crate::views::portal_card(self, s) {
            self.content.append(&pc);
        }
        if s.profiles.is_empty() && s.config_error.is_some() {
            let c = card(&[]);
            c.append(&wrapped(
                "The config cannot be used, so there are no profiles. Fix what it says above; it is read again when you save it.",
                &[],
            ));
            self.content.append(&c);
        } else if s.profiles.is_empty() {
            let c = card(&[]);
            c.append(&wrapped(
                "No profiles yet. Add a [[profile]] with a name and its .ovpn file to ~/.config/tablet/config.toml, and this is where you connect it.",
                &[],
            ));
            self.content.append(&c);
        }
        // One card for each profile there is something to say about; the
        // others are a line each, unless there is only the one.
        let quiet = |p: &ProfileView| p.phase == Phase::Off && s.profiles.len() > 1;
        for p in view::ordered(s).into_iter().filter(|p| !quiet(p)) {
            self.content.append(&self.profile_card(s, p));
        }
        for o in &s.others {
            let c = card(&[]);
            c.append(&heading("SESSION WITHOUT A PROFILE", ""));
            c.append(&wrapped(&o.config_name, &["mono"]));
            c.append(&wrapped(&o.status.describe(), &["dim"]));
            let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            btns.add_css_class("actions");
            btns.append(&self.plain_button(
                &format!("{}:end", o.path),
                "Disconnect",
                Request::Disconnect {
                    profile: None,
                    session: Some(o.path.clone()),
                },
            ));
            c.append(&btns);
            self.content.append(&c);
        }
        let off: Vec<&ProfileView> = s.profiles.iter().filter(|p| quiet(p)).collect();
        if !off.is_empty() {
            let c = card(&[]);
            c.append(&heading("OFF", ""));
            for p in off {
                let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                let l = label(&p.name, &[]);
                l.set_hexpand(true);
                l.set_tooltip_text(Some(&p.ovpn));
                row.append(&l);
                if let Some(b) = self.profile_buttons(s, p) {
                    row.append(&b);
                }
                c.append(&row);
            }
            self.content.append(&c);
        }
        let cfg = self.cfg.borrow().clone();
        for nc in crate::views::now_network_cards(self, s, &cfg) {
            self.content.append(&nc);
        }
    }

    fn profile_card(self: &Rc<Self>, s: &Snapshot, p: &ProfileView) -> gtk::Box {
        let c = card(&[phase_class(p.phase)]);
        let name = if p.default {
            format!("{} \u{b7} DEFAULT", p.name.to_uppercase())
        } else {
            p.name.to_uppercase()
        };
        let head = heading(&name, "");
        if p.phase == Phase::Off {
            head.append(&label(p.phase.label(), &["t-label", "phase", "idle"]));
        }
        c.append(&head);

        if let Some(text) = view::headline(p, tablet_core::now()) {
            let big = label(&text, &["big", phase_class(p.phase)]);
            let view = p.clone();
            self.tickers.borrow_mut().push(Ticker {
                label: big.clone(),
                text: Box::new(move |now| view::headline(&view, now).unwrap_or_default()),
            });
            c.append(&big);
        }

        if let Some(sess) = &p.session {
            let mut bits = vec![];
            if !sess.device.is_empty() {
                bits.push(sess.device.clone());
            }
            if let Some((proto, host, port)) = &sess.transport {
                if self.cfg.borrow().drawer.addresses {
                    bits.push(format!("{proto} {host}:{port}"));
                } else if !proto.is_empty() {
                    bits.push(proto.clone());
                }
            }
            match p.connected_at {
                Some(at) if p.phase != Phase::Held => {
                    bits.push(format!("connected {}", when(at, tablet_core::now())));
                }
                _ if sess.created > 0.0 => bits.push(format!(
                    "session from {}",
                    when(sess.created, tablet_core::now())
                )),
                _ => {}
            }
            if !bits.is_empty() {
                c.append(&label(&bits.join(" \u{b7} "), &["dim"]));
            }
        } else if p.phase == Phase::Off {
            let file = label(&p.ovpn, &["dim", "mono"]);
            file.set_ellipsize(gtk::pango::EllipsizeMode::Start);
            file.set_tooltip_text(Some(&p.ovpn));
            c.append(&file);
        }
        if let Some(r) = &p.reason
            && p.phase != Phase::Held
        {
            c.append(&wrapped(r, &["reason", phase_class(p.phase)]));
        }
        if p.phase == Phase::SignIn && !p.signin_page {
            c.append(&wrapped(
                &format!(
                    "openvpn3 wants a username, a password, a code or a card, and asks for it in a terminal: {}",
                    view::SIGN_IN_BY_HAND
                ),
                &["reason"],
            ));
        }
        if p.phase == Phase::Held {
            let found = p.checks.as_ref().and_then(|ch| p.health.describe(ch));
            let text = match (found, &p.checks, p.health) {
                (Some(f), _, _) => Some((f, "caution")),
                (None, None, _) => Some(("not checked yet".into(), "dim")),
                (None, Some(_), tablet_core::checks::Health::Unchecked) => {
                    Some(("no probes, so nothing proves that it works".into(), "dim"))
                }
                _ => None,
            };
            if let Some((t, class)) = text {
                c.append(&wrapped(&t, &["reason", class]));
            }
        }

        // Traffic, while there is a device to read.
        if let Some(dev) = p
            .session
            .as_ref()
            .map(|x| x.device.clone())
            .filter(|d| !d.is_empty())
            && p.phase.up()
        {
            c.append(&self.graph(&dev));
            let stats = gtk::Box::new(gtk::Orientation::Horizontal, 12);
            let down = label("", &["num"]);
            let up = label("", &["num", "dim"]);
            let heard = label("", &["num", "dim"]);
            heard.set_hexpand(true);
            heard.set_xalign(1.0);
            stats.append(&down);
            stats.append(&up);
            stats.append(&heard);
            let g = self.graphs.clone();
            let dev2 = dev.clone();
            self.tickers.borrow_mut().push(Ticker {
                label: down,
                text: Box::new(move |_| {
                    let (i, _) = g
                        .borrow()
                        .get(&dev2)
                        .map(|t| t.latest())
                        .unwrap_or_default();
                    format!("\u{2193} {}", rate(i))
                }),
            });
            let g = self.graphs.clone();
            let dev3 = dev.clone();
            self.tickers.borrow_mut().push(Ticker {
                label: up,
                text: Box::new(move |_| {
                    let (_, o) = g
                        .borrow()
                        .get(&dev3)
                        .map(|t| t.latest())
                        .unwrap_or_default();
                    format!("\u{2191} {}", rate(o))
                }),
            });
            let quiet = p.silent_for;
            let checked = p
                .checks
                .as_ref()
                .map(|ch| (ch.at, ch.probes.len(), ch.failed()));
            self.tickers.borrow_mut().push(Ticker {
                label: heard,
                text: Box::new(move |now| match (quiet, checked) {
                    (Some(q), _) => format!("server silent {}", span(q)),
                    (None, Some((at, n, f))) if n > 0 => {
                        format!("{}/{n} probes ok {}", n - f, ago(now - at))
                    }
                    _ => String::new(),
                }),
            });
            c.append(&stats);
        }

        if let Some(b) = self.profile_buttons(s, p) {
            c.append(&b);
        }
        c
    }

    /// The last minute of a device's traffic: in as a filled area in the
    /// accent, out as a line.
    fn graph(&self, dev: &str) -> gtk::Overlay {
        let area = gtk::DrawingArea::new();
        area.add_css_class("graph");
        area.set_content_height(38);
        area.set_hexpand(true);
        let g = self.graphs.clone();
        let dev = dev.to_string();
        let over = gtk::Overlay::new();
        over.set_child(Some(&area));
        let peak = label("", &["dim", "peak", "num"]);
        peak.set_halign(gtk::Align::Start);
        peak.set_valign(gtk::Align::Start);
        over.add_overlay(&peak);
        {
            let (g, dev) = (self.graphs.clone(), dev.clone());
            self.tickers.borrow_mut().push(Ticker {
                label: peak,
                text: Box::new(move |_| {
                    g.borrow()
                        .get(&dev)
                        .map(|t| t.peak())
                        .filter(|p| *p > 0.0)
                        .map(|p| format!("last minute, peak {}", rate(p)))
                        .unwrap_or_else(|| "last minute".into())
                }),
            });
        }
        area.set_draw_func(move |area, cr, w, h| {
            let (w, h) = (w as f64, h as f64);
            let fg = area.color();
            // The floor, so an empty graph is one that is quiet.
            cr.set_line_width(1.0);
            cr.set_source_rgba(fg.red() as f64, fg.green() as f64, fg.blue() as f64, 0.25);
            cr.move_to(0.0, h - 0.5);
            cr.line_to(w, h - 0.5);
            let _ = cr.stroke();
            let graphs = g.borrow();
            let Some(t) = graphs.get(&dev) else { return };
            let pts: Vec<(f64, f64)> = t.rates.iter().copied().collect();
            if pts.len() < 2 {
                return;
            }
            let top = pts
                .iter()
                .map(|(i, o)| i.max(*o))
                .fold(1024.0_f64, f64::max)
                * 1.15;
            let step = w / (GRAPH_SECS - 1) as f64;
            let x0 = w - step * (pts.len() - 1) as f64;
            let y = |v: f64| h - 1.0 - (v / top) * (h - 3.0);
            cr.move_to(x0, h);
            for (i, (rx, _)) in pts.iter().enumerate() {
                cr.line_to(x0 + step * i as f64, y(*rx));
            }
            cr.line_to(w, h);
            cr.close_path();
            cr.set_source_rgba(fg.red() as f64, fg.green() as f64, fg.blue() as f64, 0.22);
            let _ = cr.fill();
            cr.set_line_width(1.5);
            cr.set_source_rgba(fg.red() as f64, fg.green() as f64, fg.blue() as f64, 0.95);
            for (i, (rx, _)) in pts.iter().enumerate() {
                let x = x0 + step * i as f64;
                if i == 0 {
                    cr.move_to(x, y(*rx));
                } else {
                    cr.line_to(x, y(*rx));
                }
            }
            let _ = cr.stroke();
            cr.set_line_width(1.0);
            cr.set_source_rgba(fg.red() as f64, fg.green() as f64, fg.blue() as f64, 0.45);
            for (i, (_, tx)) in pts.iter().enumerate() {
                let x = x0 + step * i as f64;
                if i == 0 {
                    cr.move_to(x, y(*tx));
                } else {
                    cr.line_to(x, y(*tx));
                }
            }
            let _ = cr.stroke();
        });
        self.areas.borrow_mut().push(area);
        over
    }

    fn render_checks(self: &Rc<Self>, s: &Snapshot) {
        for nc in crate::views::checks_network_cards(s) {
            self.content.append(&nc);
        }
        let up: Vec<&ProfileView> = s
            .profiles
            .iter()
            .filter(|p| p.phase != Phase::Off)
            .collect();
        if up.is_empty() {
            let c = card(&[]);
            c.append(&wrapped("Nothing is connected. Checks run a few seconds after a tunnel comes up, every couple of minutes while it is up, after a resume, and when you press k.", &["dim"]));
            self.content.append(&c);
            return;
        }
        for p in up {
            let c = card(&[]);
            let row = heading(&format!("{} \u{b7} PROBES", p.name.to_uppercase()), "");
            let when_l = label("", &["t-label"]);
            row.append(&when_l);
            let at = p.checks.as_ref().map(|ch| ch.at);
            self.tickers.borrow_mut().push(Ticker {
                label: when_l,
                text: Box::new(move |now| match at {
                    Some(a) => format!("CHECKED {}", ago(now - a).to_uppercase()),
                    None => "NOT CHECKED YET".into(),
                }),
            });
            c.append(&row);
            match &p.checks {
                Some(ch) if !ch.probes.is_empty() => {
                    for pr in &ch.probes {
                        c.append(&probe_row(pr, &ch.device));
                    }
                }
                Some(_) => c.append(&wrapped("This profile names no probes; add some to tell a stale tunnel from an idle one.", &["dim"])),
                None => c.append(&label(
                    match (p.busy.as_deref(), p.phase) {
                        (Some("checking"), _) => "checking\u{2026}",
                        (_, Phase::Held | Phase::Stale) => "waiting for the first check",
                        _ => "nothing is checked while it is not connected",
                    },
                    &["dim"],
                )),
            }
            if let Some(ch) = &p.checks
                && let Some(dev) = p
                    .session
                    .as_ref()
                    .map(|x| x.device.as_str())
                    .filter(|d| !d.is_empty())
            {
                {
                    c.append(&heading(&format!("DNS ON {}", dev.to_uppercase()), ""));
                    match &ch.dns {
                        Some(dns) => {
                            let missing =
                                |what: &str| ch.dns_missing.iter().any(|m| m.contains(what));
                            for (have, what, right) in [
                                (&dns.servers, "resolver", "resolvers"),
                                (&dns.domains, "zone", "domains"),
                            ] {
                                if !have.is_empty() {
                                    c.append(&mark_row(
                                        (!missing(what)).then_some(true),
                                        &have.join(" "),
                                        right,
                                    ));
                                }
                            }
                            for m in &ch.dns_missing {
                                c.append(&mark_row(Some(false), &format!("missing {m}"), ""));
                            }
                            if dns.servers.is_empty()
                                && dns.domains.is_empty()
                                && ch.dns_missing.is_empty()
                            {
                                c.append(&label("nothing set, and nothing expected", &["dim"]));
                            }
                            if ch.dns_applied {
                                c.append(&label("Tablet set these itself (apply_dns)", &["dim"]));
                            }
                            if let Some(e) = &ch.dns_error {
                                c.append(&wrapped(e, &["reason", "stop"]));
                            }
                        }
                        None => c.append(&wrapped(
                            &match &ch.dns_unknown {
                                Some(why) => format!("not checked: {why}"),
                                None => "this profile names no resolvers or zones".into(),
                            },
                            &["dim"],
                        )),
                    }
                }
            }
            if let Some(sess) = &p.session {
                c.append(&heading("OPENVPN3'S COUNTERS", ""));
                c.append(&mark_row(
                    None,
                    &format!(
                        "{} in, {} out",
                        bytes(sess.stat("BYTES_IN") as f64),
                        bytes(sess.stat("BYTES_OUT") as f64)
                    ),
                    "transport",
                ));
                let (talks, text) = match (p.silent_for, p.phase) {
                    (Some(q), _) => (
                        Some(false),
                        format!("nothing from the server for {}", span(q)),
                    ),
                    (None, Phase::Held) => (Some(true), "the server is talking".into()),
                    _ => (None, "not up, so the server says nothing".into()),
                };
                c.append(&mark_row(talks, &text, ""));
                c.append(&mark_row(
                    None,
                    &format!(
                        "{} keepalive timeouts, {} reconnects",
                        sess.stat("KEEPALIVE_TIMEOUT"),
                        sess.stat("N_RECONNECT")
                    ),
                    "",
                ));
                if sess.stat("AUTH_FAILED") > 0 {
                    c.append(&mark_row(
                        (!p.phase.up()).then_some(false),
                        "the server refused a sign-in",
                        "AUTH_FAILED",
                    ));
                }
            }
            if matches!(p.phase, Phase::Held | Phase::Stale) {
                let checking = p.busy.as_deref() == Some("checking");
                let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
                btns.add_css_class("actions");
                btns.append(&self.button(
                    &format!("{}:check", p.name),
                    &view::Button {
                        label: if checking {
                            "Checking\u{2026}".into()
                        } else {
                            "Check now".into()
                        },
                        act: Act::Check(p.name.clone()),
                        primary: false,
                        enabled: !checking,
                        confirm: false,
                    },
                ));
                c.append(&btns);
            }
            self.content.append(&c);
        }
    }

    fn render_doctor(self: &Rc<Self>, s: &Snapshot) {
        let d = &s.doctor;
        let c = card(if d.broken() { &["stop"] } else { &[] });
        let row = heading("OPENVPN3", "");
        let (state, class) = if d.unsupported.is_some() {
            ("NO DRIVER", "idle")
        } else if d.not_installed {
            ("NOT FOUND", "stop")
        } else if d.broken() {
            ("BROKEN", "stop")
        } else if !d.outdated.is_empty() {
            ("OUTDATED", "caution")
        } else if d.checked == 0 {
            ("NOT CHECKED", "idle")
        } else {
            ("FINE", "frost")
        };
        row.append(&label(state, &["t-label", "phase", class]));
        c.append(&row);
        c.append(&wrapped(&d.summary(), &[]));
        if d.at > 0.0 {
            c.append(&label(&format!("looked {}", when(d.at, s.now)), &["dim"]));
        }
        for (bin, lib) in &d.missing {
            let short = bin.rsplit('/').next().unwrap_or(bin);
            c.append(&mark_row(Some(false), lib, short));
        }
        if d.broken() {
            c.append(&wrapped(
                "A library openvpn3 was built against is gone, usually after a system update. Rebuild or reinstall openvpn3; an AUR build needs `paru -S --rebuild openvpn3`.",
                &["dim"],
            ));
        }
        for svc in &d.outdated {
            c.append(&mark_row(None, svc, "old binary"));
        }
        if !d.outdated.is_empty() {
            c.append(&wrapped("These openvpn3 services still run code that has been replaced. They restart when idle; the next session may need them restarted (`sudo pkill -f openvpn3-service-`).", &["dim"]));
        }
        let btns = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        btns.add_css_class("actions");
        if d.broken() && !self.cfg.borrow().doctor.repair.trim().is_empty() {
            btns.append(&self.button(
                "doctor:repair",
                &view::Button {
                    label: "Repair".into(),
                    act: Act::Send(Request::Repair),
                    primary: view::primary(s).is_none_or(|a| a.short != "accept"),
                    enabled: true,
                    confirm: false,
                },
            ));
        }
        btns.append(&self.plain_button("doctor:look", "Look again", Request::Doctor));
        c.append(&btns);
        self.content.append(&c);

        let cfgc = card(&[]);
        cfgc.append(&heading("SETUP", ""));
        match &s.config_error {
            Some(e) => cfgc.append(&mark_row(Some(false), e, "config")),
            None => cfgc.append(&mark_row(
                Some(true),
                &format!(
                    "{} profile{}",
                    s.profiles.len(),
                    if s.profiles.len() == 1 { "" } else { "s" }
                ),
                "config",
            )),
        }
        cfgc.append(&mark_row(
            s.openvpn3.then_some(true),
            if s.openvpn3 {
                "session manager running"
            } else {
                "session manager idle (starts with a session)"
            },
            "",
        ));
        self.content.append(&cfgc);
        self.content
            .append(&crate::views::doctor_network_card(s, &self.cfg.borrow()));
    }

    fn render_history(&self, s: &Snapshot) {
        let c = card(&[]);
        c.append(&heading("WHAT HAPPENED", "NEWEST FIRST"));
        if s.history.is_empty() {
            c.append(&label("Nothing yet.", &["dim"]));
        }
        for e in &s.history {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let class = match e.what.as_str() {
                "connected" | "reconnected" | "recovered" | "repaired" => "frost",
                "stale" | "failed" | "dropped" | "broken" => "stop",
                "reconnecting" | "signin" => "caution",
                _ => "idle",
            };
            let who = if e.profile.is_empty() {
                "openvpn3"
            } else {
                &e.profile
            };
            let w = label(
                &format!("{who} {}", tablet_core::text::happened(&e.what)),
                &["what", class],
            );
            w.set_hexpand(true);
            row.append(&w);
            row.append(&label(&when(e.at, s.now), &["dim", "num"]));
            c.append(&row);
            if !e.detail.is_empty() {
                c.append(&wrapped(&e.detail, &["dim", "reason"]));
            }
        }
        self.content.append(&c);
    }
}

/// The names under which what Enter does is on offer.
const PRIMARY: &str = "primary:";

fn primary_name(a: &view::Action) -> String {
    format!(
        "{PRIMARY}{}",
        serde_json::to_string(&a.request).unwrap_or_default()
    )
}

/// `/home/me/x` as `~/x`.
fn tilde(p: &str) -> String {
    tablet_core::paths::tilde(std::path::Path::new(p))
}

/// What the current tab shows, without the clock: when this is unchanged,
/// the tab is not rebuilt (tickers keep the times moving).
fn signature(s: &Snapshot, tab: Tab) -> String {
    let mut s = s.clone();
    s.now = 0.0;
    for p in &mut s.profiles {
        p.silent_for = p.silent_for.map(|q| (q / 15.0).floor());
        if let Some(sess) = &mut p.session {
            // Counters move all the time; the Checks tab shows them to the
            // nearest change of a whole unit at most.
            if tab != Tab::Checks {
                sess.stats.clear();
            } else {
                for v in sess.stats.values_mut() {
                    *v /= 100_000;
                }
            }
        }
    }
    for o in &mut s.others {
        o.stats.clear();
    }
    // Live byte/packet counters and probe timings only need to trigger rebuilds on Checks.
    if tab != Tab::Checks {
        for l in &mut s.network.links {
            l.counters = Default::default();
        }
        if let Some(lan) = &mut s.network.lan {
            lan.at = 0.0;
            lan.portal_ms = None;
            lan.dns_ms = None;
            for pr in &mut lan.probes {
                pr.ms = 0;
            }
        }
        for p in &mut s.profiles {
            if let Some(ch) = &mut p.checks {
                ch.at = 0.0;
                for pr in &mut ch.probes {
                    pr.ms = 0;
                }
            }
        }
    }
    if tab != Tab::Wifi {
        s.network.wifi.networks.clear();
    } else {
        s.network.wifi.active_rate_mbps = None;
        s.network.wifi.active_rssi = s.network.wifi.active_rssi.map(|r| (r / 5) * 5);
        for n in &mut s.network.wifi.networks {
            n.rssi_dbm = (n.rssi_dbm / 5) * 5;
        }
    }
    format!("{tab:?}{}", serde_json::to_string(&s).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_reopen_resets_heard_without_flashing_offline() {
        let mut l = Liveness::default();
        assert!(!l.heard_now(100.0));
        // Hidden for well past QUIET_FOR; opening resets heard so the first tick stays quiet.
        l.opened(160.0);
        assert!(l.lost.is_none());
        assert!(l.begin_ping(161.0).is_none());
        // Open and idle past QUIET_FOR: sends one Ping, not repeats.
        let seq = l.begin_ping(160.0 + QUIET_FOR + 0.1).unwrap();
        assert!(l.begin_ping(160.0 + QUIET_FOR + 1.0).is_none());
        // Failed ping marks lost; subsequent Alive clears lost and resets heard.
        assert_eq!(
            l.finish_ping(seq, false, 185.0),
            PingOutcome::Lost { changed: true }
        );
        assert_eq!(l.lost, Some(160.0));
        // Opening while already known lost does not hide the offline state.
        l.opened(190.0);
        assert_eq!(l.lost, Some(160.0));
        assert!(l.heard_now(195.0));
        assert!(l.lost.is_none());
        assert!(!l.pinging);
        assert!(l.begin_ping(200.0).is_none());
    }

    #[test]
    fn stale_failed_ping_is_ignored_after_reconnect_or_heard() {
        let mut l = Liveness::default();
        l.heard_now(100.0);

        let old_seq = l.begin_ping(100.0 + QUIET_FOR + 1.0).unwrap();
        l.reconnected();
        assert_eq!(l.finish_ping(old_seq, false, 130.0), PingOutcome::Stale);
        assert!(l.lost.is_none());

        let old_seq = l.begin_ping(100.0 + QUIET_FOR + 2.0).unwrap();
        assert!(!l.heard_now(131.0));
        assert_eq!(l.finish_ping(old_seq, false, 135.0), PingOutcome::Stale);
        assert!(l.lost.is_none());
    }

    #[test]
    #[ignore = "requires GTK4 display (run under xvfb-run or broadwayd)"]
    fn wifi_form_focus_and_dropout_live() {
        use tablet_core::model::Ask;
        use tablet_core::network::{WifiNetwork, WifiSecurity, WifiState};

        let pump = |ms: u64| {
            let ctx = glib::MainContext::default();
            let until = Instant::now() + Duration::from_millis(ms);
            while Instant::now() < until {
                while ctx.iteration(false) {}
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let make_snap = |nets: Vec<WifiNetwork>, with_ask: bool| -> Snapshot {
            let mut s = Snapshot::default();
            s.network.online = true;
            s.network.wifi = WifiState {
                backend: "iwd".into(),
                device: Some("wlan0".into()),
                powered: true,
                networks: nets,
                ..Default::default()
            };
            if with_ask {
                s.asks.push(Ask {
                    id: 1,
                    profile: "work".into(),
                    requester: "agent".into(),
                    reason: "test".into(),
                    ..Default::default()
                });
            }
            s
        };
        let net = |ssid: &str, sec: WifiSecurity, connected: bool| WifiNetwork {
            id: ssid.into(),
            ssid: ssid.into(),
            band: "5 GHz".into(),
            rssi_dbm: -60,
            security: sec,
            connected,
            saved: false,
            ..Default::default()
        };

        let app = gtk::Application::builder()
            .application_id("org.lamproom.tablet.test")
            .flags(gtk::gio::ApplicationFlags::NON_UNIQUE)
            .build();
        let (tx, _rx) = async_channel::unbounded();
        app.connect_activate(move |app| {
            let board = Board::new(app, tx.clone(), true);
            board.drawer().window().present();
            pump(50);

            let both = vec![
                net("Lab-WPA3", WifiSecurity::Wpa3, false),
                net("Home-5G", WifiSecurity::Wpa2, false),
            ];
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));
            board.set_tab(Tab::Wifi);
            board.drawer().open(None, |_| {});
            board.render();
            pump(50);

            // 1a. Select AP, verify pw_in is rooted and focused, type secret, drop AP from scan.
            board.set_wifi_selected(Some("Lab-WPA3".into()));
            pump(30);
            let pw = board
                .wifi_pw
                .borrow()
                .clone()
                .expect("password entry must be mounted");
            let focused =
                gtk::prelude::GtkWindowExt::focus(board.drawer().window()).expect("pw focused");
            assert!(
                focused.is_ancestor(&pw) || &focused == pw.upcast_ref::<gtk::Widget>(),
                "password entry must grab focus on open"
            );
            pw.set_text("secret");
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(
                    vec![net("Home-5G", WifiSecurity::Wpa2, false)],
                    true,
                )),
            }));
            pump(30);
            assert_eq!(board.wifi_selected().as_deref(), Some("Lab-WPA3"));
            assert_eq!(board.wifi_pw.borrow().as_ref().unwrap().text(), "secret");

            // 1b. Clear text and focus, drop AP again -> selection clears cleanly without panic.
            board.wifi_pw.borrow().as_ref().unwrap().set_text("");
            gtk::prelude::GtkWindowExt::set_focus(board.drawer().window(), None::<&gtk::Widget>);
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(
                    vec![net("Home-5G", WifiSecurity::Wpa2, false)],
                    true,
                )),
            }));
            pump(30);
            assert_eq!(board.wifi_selected(), None);

            // 1c. Re-select AP, keep focus, AP becomes connected -> form closes, unfocused = true.
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));
            board.set_wifi_selected(Some("Lab-WPA3".into()));
            pump(30);
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(
                    vec![
                        net("Lab-WPA3", WifiSecurity::Wpa3, true),
                        net("Home-5G", WifiSecurity::Wpa2, false),
                    ],
                    true,
                )),
            }));
            pump(30);
            assert_eq!(board.wifi_selected(), None);
            let f2 = gtk::prelude::GtkWindowExt::focus(board.drawer().window());
            assert!(
                f2.is_none(),
                "expected no focus after submit, got {f2:?} (name={:?})",
                f2.as_ref().map(|w| w.widget_name())
            );
            assert!(board.unfocused.get());

            // 2. Submit via set_wifi_selected(None) while pw_in focused -> no stale GtkText, unfocused = true.
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));
            board.set_wifi_selected(Some("Lab-WPA3".into()));
            pump(30);
            assert!(gtk::prelude::GtkWindowExt::focus(board.drawer().window()).is_some());
            board.set_wifi_selected(None);
            pump(30);
            let f2 = gtk::prelude::GtkWindowExt::focus(board.drawer().window());
            assert!(
                f2.is_none(),
                "expected no focus after submit, got {f2:?} (name={:?})",
                f2.as_ref().map(|w| w.widget_name())
            );
            assert!(board.unfocused.get());

            // 3a. Open hidden form, move focus to filter, type "Home" -> focus stays in filter.
            board.toggle_hidden_wifi();
            pump(30);
            let fe = board
                .wifi_filter_entry
                .borrow()
                .clone()
                .expect("filter entry must be mounted");
            let hidden_focused =
                gtk::prelude::GtkWindowExt::focus(board.drawer().window()).expect("ssid focused");
            assert!(!hidden_focused.is_ancestor(&fe));
            assert!(fe.grab_focus());
            fe.set_text("Home");
            pump(250);
            assert!(board.wifi_hidden_open());
            assert!(
                board.focus_in_filter(),
                "filter must keep focus with hidden form open"
            );
            board.toggle_hidden_wifi();
            pump(30);

            // 3b-pre. Mutual exclusion: opening AP form while hidden form is open closes hidden and focuses pw_in.
            board.toggle_hidden_wifi();
            pump(30);
            assert!(board.wifi_hidden_open());
            let fe = board.wifi_filter_entry.borrow().clone().unwrap();
            fe.set_text("");
            pump(250);
            board.set_wifi_selected(Some("Lab-WPA3".into()));
            pump(30);
            assert!(
                !board.wifi_hidden_open(),
                "AP selection must close hidden form"
            );
            assert_eq!(board.wifi_selected().as_deref(), Some("Lab-WPA3"));
            let pw = board.wifi_pw.borrow().clone().expect("pw_in mounted");
            let focused_after_switch =
                gtk::prelude::GtkWindowExt::focus(board.drawer().window()).expect("pw focused");
            assert!(
                focused_after_switch.is_ancestor(&pw)
                    || &focused_after_switch == pw.upcast_ref::<gtk::Widget>(),
                "pw_in must have focus after switching from hidden form"
            );

            // 3b. Select AP with clear filter, move focus to filter, type "Lab" -> form stays open & no focus theft.
            let fe = board.wifi_filter_entry.borrow().clone().unwrap();
            assert!(fe.grab_focus());
            fe.set_text("Lab");
            pump(250);
            assert_eq!(board.wifi_selected().as_deref(), Some("Lab-WPA3"));
            assert!(board.wifi_pw.borrow().is_some());
            assert!(
                board.focus_in_filter(),
                "filter must keep focus with selected form open"
            );

            // Full rebuild with non-empty saved filter keeps focus on a named join button.
            board.set_wifi_selected(None);
            pump(50);
            let join_btn = named(&board.content, "wifi:join:Lab-WPA3").expect("join button");
            assert!(join_btn.grab_focus());
            board.built.borrow_mut().clear();
            board.render();
            pump(250);
            let still =
                gtk::prelude::GtkWindowExt::focus(board.drawer().window()).map(|w| w.widget_name());
            assert_eq!(still.as_deref(), Some("wifi:join:Lab-WPA3"));

            board.drawer().window().close();
            app.quit();
        });
        app.run_with_args::<&str>(&[]);
    }
}
