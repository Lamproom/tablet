//! The drawer: an agent's request when one waits, then six tabs. Now has
//! each profile's state, its traffic, LAN/Wi-Fi cards and the buttons that fit;
//! Wi-Fi manages scanning and joining; Map shows interfaces, routes and DNS;
//! Checks has the probe matrix, DNS, counters and `why`; Doctor has openvpn3 and
//! network-stack health; History has what happened.

use bar_anchor::Anchor;
use bar_anchor::drawer::{self, Close, Drawer, Opening, Options, Presence, ToggleAction};
use bar_anchor::keys::{self, Nav, NavKeys, Press};
use bar_anchor::kit::{self, Emphasis, Mark};
use bar_anchor::look::Ink;
use bar_anchor::widgets::{self, Again, Header, Notice, Status, Tabs, Tone, clear};
use gtk::prelude::*;
use gtk::{gdk, glib};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tablet_core::config::Config;
use tablet_core::model::{Phase, ProfileView, Snapshot};
use tablet_core::network::{WifiNetwork, WifiSecurity};
use tablet_core::protocol::{Event, Request, SecretString};
use tablet_core::route::{TraceReport, TraceStage};
use tablet_core::text::{ago, bytes, day_heading, hhmm, rate, span, when};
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
    /// Interactive `tablet why` trace result tagged with request sequence.
    WhyResult {
        seq: u64,
        report: Box<TraceReport>,
    },
    /// Interactive `tablet why` lookup failed tagged with request sequence.
    WhyFailed {
        seq: u64,
        error: String,
    },
}

const DOT: &str = "\u{25cf}";
/// Seconds of traffic the graph keeps.
const GRAPH_SECS: usize = 60;
/// How long a command's message stays in the notice line, and an error.
const NOTICE_FOR: Duration = Duration::from_secs(4);
const ERROR_FOR: Duration = bar_anchor::widgets::FLASH_ERROR;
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
    /// The stream ended: only a new one says how things are.
    ended: bool,
    /// When the last snapshot or ping reply came.
    heard: f64,
    /// A quiet-period ping is already in flight.
    pinging: bool,
    /// When the last ping went out.
    asked: f64,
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
        self.asked = 0.0;
        self.ended = false;
    }

    /// A command's answer: the daemon is there, but behind a stream that
    /// ended the snapshot shown is still the old one.
    fn answered(&mut self, now: f64) -> bool {
        !self.ended && self.heard_now(now)
    }

    /// The daemon's stream ended; returns true on transition from online.
    fn stream_ended(&mut self, now: f64) -> bool {
        self.ended = true;
        self.lose(now)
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
        // Offline too, while the stream holds: a daemon that was only
        // stalled has nothing new to say, so nothing else would bring the
        // buttons back.
        if !self.ended
            && !self.pinging
            && self.heard > 0.0
            && now - self.heard.max(self.asked) > QUIET_FOR
        {
            self.seq = self.seq.wrapping_add(1);
            self.pinging = true;
            self.asked = now;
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

    fn slug(self) -> &'static str {
        match self {
            Tab::Now => "now",
            Tab::Wifi => "wifi",
            Tab::Map => "map",
            Tab::Checks => "checks",
            Tab::Doctor => "doctor",
            Tab::History => "history",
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

/// Wrapped text that uses a plain label when short (avoiding ScrolledWindow
/// min-height inflation) and scrolls only once long.
fn bounded(text: &str, classes: &[&str]) -> gtk::Widget {
    let l = wrapped(text, classes);
    l.set_selectable(false);
    if text.len() <= 220 && text.lines().count() <= 3 {
        return l.upcast();
    }
    let sw = gtk::ScrolledWindow::new();
    sw.set_hscrollbar_policy(gtk::PolicyType::Never);
    sw.set_propagate_natural_height(true);
    sw.set_max_content_height(ASK_TEXT_MAX);
    sw.set_child(Some(&l));
    sw.upcast()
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

fn phase_tone(p: Phase) -> Status {
    match p {
        Phase::Held => Status::Frost,
        Phase::Off => Status::Idle,
        Phase::Starting | Phase::Reconnecting | Phase::SignIn => Status::Caution,
        Phase::Stale => Status::Burn,
        Phase::Failed | Phase::Dropped => Status::Stop,
    }
}

/// The header's state for the lamp's: its color, and whether it is plain
/// (up, and not proven yet).
fn lamp_status(lamp: &str) -> (Status, bool) {
    match lamp {
        "held" => (Status::Frost, false),
        "lan-ok" | "wifi-ok" => (Status::Go, false),
        "unchecked" => (Status::Idle, true),
        "degraded" | "connecting" | "signin" | "asking" => (Status::Caution, false),
        "portal" | "stale" => (Status::Burn, false),
        "failed" | "dropped" | "broken" | "down" => (Status::Stop, false),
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
    fn sample(&mut self, now: (u64, u64), at: f64) {
        if let Some((rx, tx)) = self.last {
            // A rebuild ticks too, between two seconds.
            let secs = at - self.at;
            if (0.0..0.5).contains(&secs) {
                return;
            }
            let secs = secs.max(1.0);
            let r = (
                now.0.saturating_sub(rx) as f64 / secs,
                now.1.saturating_sub(tx) as f64 / secs,
            );
            self.rates.push_back(r);
            while self.rates.len() > GRAPH_SECS {
                self.rates.pop_front();
            }
        }
        self.last = Some(now);
        self.at = at;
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
    panel: gtk::Box,
    footer_box: gtk::Box,
    last_hints: RefCell<Vec<(&'static str, &'static str)>>,
    /// The footer says what a second press would do, instead of the keys.
    prompting: Cell<bool>,
    /// What the notice line last said for a moment, and for how long.
    flashed: RefCell<Option<(String, Tone, Duration)>>,
    /// Daemon liveness and quiet-period ping state.
    live: Cell<Liveness>,
    /// The stream is back and its first snapshot has not come yet.
    relinked: Cell<bool>,
    /// A rebuild took the focused button away: Enter is nobody's until you
    /// move again, with an arrow or to a tab.
    unfocused: Cell<bool>,
    /// Tab led out of a field or a form, or it went under the typing. What is
    /// typed next may still be meant for it, so Enter and the single-letter
    /// shortcuts wait until an arrow, Esc, or a click on a tab.
    left_field: Cell<bool>,
    /// True while `render_body` is tearing down and rebuilding widgets, so
    /// focus churn inside it does not refresh the footer until it finishes.
    rebuilding: Cell<bool>,
    /// The profile whose reconnect was pressed once and takes a second press.
    again: RefCell<Again>,
    /// When that first press was.
    first_press: Cell<Option<Instant>>,
    /// Since when each button (and what Enter does) has been there.
    since: RefCell<HashMap<String, Instant>>,
    /// The buttons there are.
    drawn: RefCell<HashSet<String>>,
    /// Where each was when last looked at, and when a rebuild last moved
    /// things.
    places: RefCell<HashMap<String, (i32, i32)>>,
    rebuilt_at: Cell<Option<Instant>>,
    ask: gtk::Box,
    built_ask: RefCell<String>,
    ask_tickers: RefCell<Vec<Ticker>>,
    tabs: Tabs<Tab>,
    scroll: gtk::ScrolledWindow,
    content: gtk::Box,
    tickers: RefCell<Vec<Ticker>>,
    graphs: Graphs,
    areas: RefCell<Vec<gtk::DrawingArea>>,
    wifi_filter: RefCell<String>,
    wifi_selected: RefCell<Option<String>>,
    /// Two networks may share the name: which of them is selected.
    wifi_selected_sec: Cell<Option<WifiSecurity>>,
    wifi_hidden_open: Cell<bool>,
    /// The hidden network's form while it is open, and its Join button: a
    /// rebuild puts the same one back, with what was typed in it.
    wifi_hidden_form: RefCell<Option<(gtk::Box, gtk::Button)>>,
    wifi_list: RefCell<Option<gtk::Box>>,
    wifi_radio: RefCell<Option<kit::SwitchHandle>>,
    wifi_count: RefCell<Option<gtk::Label>>,
    wifi_filter_entry: RefCell<Option<gtk::SearchEntry>>,
    wifi_pw: RefCell<Option<gtk::PasswordEntry>>,
    wifi_pw_draft: RefCell<Option<SecretString>>,
    wifi_auto: RefCell<Option<gtk::CheckButton>>,
    wifi_auto_draft: Cell<Option<bool>>,
    wifi_focus_form: Cell<bool>,
    egress_ip: RefCell<Option<String>>,
    egress_pending: Cell<bool>,
    why_host: RefCell<String>,
    why_trace: RefCell<Option<TraceReport>>,
    why_at: Cell<Option<f64>>,
    why_error: RefCell<Option<String>>,
    why_pending: Cell<bool>,
    why_seq: Cell<u64>,
    why_entry: RefCell<Option<gtk::Entry>>,
    why_result_box: RefCell<Option<gtk::Box>>,
    checks_cards_box: RefCell<Option<gtk::Box>>,
}

impl Board {
    /// `shot` is screenshot mode: a plain window, alone, with no daemon.
    pub fn new(app: &gtk::Application, tx: async_channel::Sender<Msg>, shot: bool) -> Rc<Board> {
        let (cfg, _) = Config::load();

        let header = Header::new("TABLET");
        let notice = Notice::new();

        let ask = gtk::Box::new(gtk::Orientation::Vertical, 8);
        ask.set_visible(false);

        let tabs = Tabs::new(&Tab::ALL.map(|t| (t, t.label())), true);
        tabs.set_compact(true);

        let content = gtk::Box::new(gtk::Orientation::Vertical, 10);
        let (scroll_overlay, scroll) = kit::scroll_body(&content);

        let footer_box = gtk::Box::new(gtk::Orientation::Vertical, 0);
        footer_box.add_css_class("footer");
        let panel = gtk::Box::new(gtk::Orientation::Vertical, 12);
        panel.add_css_class("panel");
        panel.append(&header.root);
        panel.append(notice.widget());
        panel.append(&ask);
        panel.append(tabs.widget());
        panel.append(&scroll_overlay);
        panel.append(&footer_box);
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
            panel,
            footer_box,
            last_hints: RefCell::new(vec![]),
            prompting: Cell::new(false),
            flashed: RefCell::new(None),
            live: Cell::new(Liveness::default()),
            relinked: Cell::new(false),
            unfocused: Cell::new(false),
            left_field: Cell::new(false),
            rebuilding: Cell::new(false),
            again: RefCell::new(Again::default()),
            first_press: Cell::new(None),
            since: RefCell::new(HashMap::new()),
            drawn: RefCell::new(HashSet::new()),
            places: RefCell::new(HashMap::new()),
            rebuilt_at: Cell::new(None),
            ask,
            built_ask: RefCell::new(String::new()),
            ask_tickers: RefCell::new(vec![]),
            tabs,
            scroll,
            content,
            tickers: RefCell::new(vec![]),
            graphs: Rc::new(RefCell::new(HashMap::new())),
            areas: RefCell::new(vec![]),
            wifi_filter: RefCell::new(String::new()),
            wifi_selected: RefCell::new(None),
            wifi_selected_sec: Cell::new(None),
            wifi_hidden_open: Cell::new(false),
            wifi_hidden_form: RefCell::new(None),
            wifi_list: RefCell::new(None),
            wifi_radio: RefCell::new(None),
            wifi_count: RefCell::new(None),
            wifi_filter_entry: RefCell::new(None),
            wifi_pw: RefCell::new(None),
            wifi_pw_draft: RefCell::new(None),
            wifi_auto: RefCell::new(None),
            wifi_auto_draft: Cell::new(None),
            wifi_focus_form: Cell::new(false),
            egress_ip: RefCell::new(None),
            egress_pending: Cell::new(false),
            why_host: RefCell::new(String::new()),
            why_trace: RefCell::new(None),
            why_at: Cell::new(None),
            why_error: RefCell::new(None),
            why_pending: Cell::new(false),
            why_seq: Cell::new(0),
            why_entry: RefCell::new(None),
            why_result_box: RefCell::new(None),
            checks_cards_box: RefCell::new(None),
        });
        d.connect();
        d
    }

    fn connect(self: &Rc<Self>) {
        let w = Rc::downgrade(self);
        self.tabs.connect_selected(move |tab| {
            if let Some(d) = w.upgrade() {
                d.left_field.set(false);
                d.unfocused.set(false);
                d.set_tab(tab);
                d.sync_footer();
            }
        });
        let w = Rc::downgrade(self);
        self.drawer.window().connect_focus_widget_notify(move |_| {
            if let Some(d) = w.upgrade().filter(|d| !d.rebuilding.get()) {
                d.sync_footer();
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
        // The notice comes and goes above everything, and moves it.
        for prop in ["visible", "label"] {
            let w = Rc::downgrade(self);
            self.notice
                .widget()
                .connect_notify_local(Some(prop), move |_, _| {
                    if let Some(d) = w.upgrade().filter(|d| d.drawer.is_open()) {
                        d.before_rebuild();
                    }
                });
        }
        let w = Rc::downgrade(self);
        self.drawer.on_hidden(move || {
            if let Some(d) = w.upgrade() {
                d.forget_content();
            }
        });
        // What one open was about is forgotten when it closes.
        let w = Rc::downgrade(self);
        self.drawer.on_close(move |_| {
            if let Some(d) = w.upgrade() {
                d.left_field.set(false);
                d.unfocused.set(false);
                d.again.borrow_mut().reset();
                d.end_prompt();
                d.since.borrow_mut().clear();
                d.places.borrow_mut().clear();
                d.rebuilt_at.set(None);
                // Clear revealed egress IP and transient Wi-Fi prompts on close.
                d.egress_ip.borrow_mut().take();
                d.egress_pending.set(false);
                d.wifi_selected.borrow_mut().take();
                d.wifi_hidden_open.set(false);
                d.wifi_hidden_form.borrow_mut().take();
                d.wifi_filter.borrow_mut().clear();
                d.wifi_list.borrow_mut().take();
                d.wifi_radio.borrow_mut().take();
                d.wifi_count.borrow_mut().take();
                d.wifi_filter_entry.borrow_mut().take();
                d.wifi_pw.borrow_mut().take();
                d.wifi_pw_draft.borrow_mut().take();
                d.wifi_auto.borrow_mut().take();
                d.wifi_auto_draft.set(None);
                d.wifi_focus_form.set(false);
                d.why_seq.set(d.why_seq.get().wrapping_add(1));
                d.why_entry.borrow_mut().take();
                d.why_result_box.borrow_mut().take();
                d.checks_cards_box.borrow_mut().take();
                d.why_trace.borrow_mut().take();
                d.why_error.borrow_mut().take();
                d.why_at.set(None);
                d.why_pending.set(false);
            }
        });
    }

    /// Nothing typed (a passphrase) stays behind a hidden drawer.
    fn forget_content(&self) {
        self.tickers.borrow_mut().clear();
        self.areas.borrow_mut().clear();
        // The window would keep the focused field, and its text, alive.
        gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
        clear(&self.content);
        self.built.borrow_mut().clear();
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
                // The daemon sends this as it takes the board on. Said any
                // earlier, on a connection of its own, "visible" may come
                // before there is a board, and the daemon forgets it.
                if self.relinked.replace(false) {
                    self.drawer.reconnected();
                }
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
                self.relinked.set(true);
            }
            Msg::Alive => {
                let mut l = self.live.get();
                let recovered = l.answered(tablet_core::now());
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
            Msg::Error(e) => self.say(&e, true),
            Msg::Said(m) => self.say(&m, false),
            Msg::Egress(ip) => {
                if !self.drawer.is_open() || !self.egress_pending.get() {
                    return;
                }
                self.egress_pending.set(false);
                *self.egress_ip.borrow_mut() = Some(ip);
                self.redraw_map();
            }
            Msg::EgressFailed(e) => {
                self.egress_pending.set(false);
                if self.drawer.is_open() {
                    self.redraw_map();
                    self.say(&e, true);
                }
            }
            Msg::WhyResult { seq, report } => {
                if !self.drawer.is_open() || seq != self.why_seq.get() {
                    return;
                }
                self.why_pending.set(false);
                self.why_at.set(Some(tablet_core::now()));
                *self.why_error.borrow_mut() = None;
                *self.why_trace.borrow_mut() = Some(*report);
                if let Some(b) = self.why_result_box.borrow().as_ref() {
                    crate::views::populate_why_result(
                        b,
                        self.why_trace.borrow().as_ref(),
                        self.why_at.get(),
                        None,
                        false,
                    );
                }
            }
            Msg::WhyFailed { seq, error } => {
                if !self.drawer.is_open() || seq != self.why_seq.get() {
                    return;
                }
                self.why_pending.set(false);
                *self.why_error.borrow_mut() = Some(error);
                if let Some(b) = self.why_result_box.borrow().as_ref() {
                    crate::views::populate_why_result(
                        b,
                        self.why_trace.borrow().as_ref(),
                        self.why_at.get(),
                        self.why_error.borrow().as_deref(),
                        false,
                    );
                }
            }
        }
    }

    pub(crate) fn wifi_filter(&self) -> String {
        self.wifi_filter.borrow().clone()
    }

    /// `e` is the filter there is now.
    pub(crate) fn is_wifi_filter(&self, e: &gtk::SearchEntry) -> bool {
        self.wifi_filter_entry.borrow().as_ref() == Some(e)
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

    pub(crate) fn is_online(&self) -> bool {
        self.live.get().lost.is_none()
    }

    pub(crate) fn send_req(&self, req: Request) {
        self.send(req);
    }

    pub(crate) fn register_drawn(&self, name: &str) {
        self.drawn.borrow_mut().insert(name.to_string());
        self.offer(name);
    }

    pub(crate) fn clear_tickers(&self) {
        self.tickers.borrow_mut().clear();
    }

    /// Keeps a label's text up to date without a rebuild, every second.
    pub(crate) fn keep_current(
        self: &Rc<Self>,
        label: &gtk::Label,
        text: impl Fn(&Snapshot) -> Option<String> + 'static,
    ) {
        let me = Rc::downgrade(self);
        let last = label.label().to_string();
        self.tickers.borrow_mut().push(Ticker {
            label: label.clone(),
            text: Box::new(move |_| {
                me.upgrade()
                    .and_then(|d| d.snap.borrow().as_ref().and_then(&text))
                    .unwrap_or_else(|| last.clone())
            }),
        });
    }

    pub(crate) fn toggle_wifi_radio(self: &Rc<Self>, want: bool) -> bool {
        if !self.is_online() || !self.settled("wifi:radio") {
            return false;
        }
        if !want
            && (self.just_pressed("wifi:power:off")
                || !self.confirm_again("wifi:power:off", "Press again to disable Wi-Fi"))
        {
            return false;
        }
        self.send(Request::WifiPower { enabled: want });
        true
    }

    pub(crate) fn save_and_clear_focus_in(&self, container: &gtk::Box) -> Option<String> {
        let focus_w = gtk::prelude::GtkWindowExt::focus(self.drawer.window())?;
        if !focus_w.is_ancestor(container) && &focus_w != container.upcast_ref::<gtk::Widget>() {
            return None;
        }
        let name = Some(focus_w.widget_name().to_string()).filter(|n| n.contains(':'));
        gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
        if name.is_none() {
            self.unfocused.set(true);
        }
        name
    }

    pub(crate) fn restore_focus_in(&self, container: &gtk::Box, prev: Option<String>) {
        if let Some(name) = prev {
            let same = named(container, &name);
            self.scroll_to_focus(false);
            if same.is_none_or(|w| !w.grab_focus()) {
                gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
                self.unfocused.set(true);
            }
            self.scroll_to_focus(true);
        }
    }

    /// Whether the list goes to what gets the focus.
    fn scroll_to_focus(&self, on: bool) {
        if let Some(v) = self.scroll.child().and_downcast::<gtk::Viewport>() {
            v.set_scroll_to_focus(on);
        }
    }

    pub(crate) fn clear_wifi_state_quiet(&self) {
        self.wifi_hidden_open.set(false);
        self.wifi_hidden_form.borrow_mut().take();
        self.wifi_selected.borrow_mut().take();
        self.wifi_focus_form.set(false);
        self.wifi_pw.borrow_mut().take();
        self.wifi_pw_draft.borrow_mut().take();
        self.wifi_auto.borrow_mut().take();
        self.wifi_auto_draft.set(None);
    }

    pub(crate) fn stash_wifi_pw_draft(&self) {
        if let Some(pw) = self.wifi_pw.borrow().as_ref() {
            let txt = SecretString::new(pw.text().into());
            if !txt.is_empty() {
                *self.wifi_pw_draft.borrow_mut() = Some(txt);
            }
        }
        if let Some(chk) = self.wifi_auto.borrow().as_ref() {
            self.wifi_auto_draft.set(Some(chk.is_active()));
        }
    }

    pub(crate) fn take_wifi_pw_draft(&self) -> Option<SecretString> {
        self.wifi_pw_draft.borrow_mut().take()
    }

    pub(crate) fn set_wifi_auto(&self, chk: Option<gtk::CheckButton>) {
        *self.wifi_auto.borrow_mut() = chk;
    }

    pub(crate) fn take_wifi_auto_draft(&self) -> Option<bool> {
        self.wifi_auto_draft.replace(None)
    }

    fn clear_wifi_pw(&self) {
        let pw = self.wifi_pw.borrow_mut().take();
        if let Some(pw) = pw {
            pw.set_text("");
        }
        self.wifi_pw_draft.borrow_mut().take();
    }

    pub(crate) fn clear_wifi_selected_quiet(&self) {
        self.wifi_selected.borrow_mut().take();
        self.clear_wifi_pw();
        self.wifi_auto.borrow_mut().take();
        self.wifi_auto_draft.set(None);
    }

    pub(crate) fn is_wifi_selected(&self, n: &WifiNetwork) -> bool {
        self.wifi_selected.borrow().as_deref() == Some(n.ssid.as_str())
            && self
                .wifi_selected_sec
                .get()
                .is_none_or(|sec| sec == n.security)
    }

    pub(crate) fn select_wifi(self: &Rc<Self>, n: &WifiNetwork) {
        self.pick_wifi(Some(n.ssid.clone()), Some(n.security));
    }

    pub(crate) fn set_wifi_selected(self: &Rc<Self>, ssid: Option<String>) {
        self.pick_wifi(ssid, None);
    }

    fn pick_wifi(self: &Rc<Self>, ssid: Option<String>, sec: Option<WifiSecurity>) {
        self.wifi_selected_sec.set(sec);
        if ssid.is_some() {
            self.wifi_hidden_open.set(false);
            self.wifi_hidden_form.borrow_mut().take();
        }
        self.wifi_focus_form.set(ssid.is_some());
        self.clear_wifi_pw();
        self.wifi_auto.borrow_mut().take();
        self.wifi_auto_draft.set(None);
        *self.wifi_selected.borrow_mut() = ssid;
        self.built.borrow_mut().clear();
        self.render();
    }

    pub(crate) fn wifi_hidden_form(&self) -> Option<(gtk::Box, gtk::Button)> {
        self.wifi_hidden_form.borrow().clone()
    }

    pub(crate) fn set_wifi_hidden_form(&self, form: &gtk::Box, join: &gtk::Button) {
        *self.wifi_hidden_form.borrow_mut() = Some((form.clone(), join.clone()));
    }

    pub(crate) fn wifi_hidden_open(&self) -> bool {
        self.wifi_hidden_open.get()
    }

    pub(crate) fn toggle_hidden_wifi(self: &Rc<Self>) {
        let open = !self.wifi_hidden_open.get();
        if open {
            self.wifi_selected.borrow_mut().take();
            self.clear_wifi_pw();
            self.wifi_auto.borrow_mut().take();
            self.wifi_auto_draft.set(None);
        }
        self.wifi_hidden_open.set(open);
        self.wifi_hidden_form.borrow_mut().take();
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

    /// The other tabs do not show the egress address.
    fn redraw_map(self: &Rc<Self>) {
        if self.tab.get() == Tab::Map {
            self.built.borrow_mut().clear();
            self.render();
        }
    }

    pub(crate) fn egress_ip(&self) -> Option<String> {
        self.egress_ip.borrow().clone()
    }

    pub(crate) fn egress_pending(&self) -> bool {
        self.egress_pending.get()
    }

    pub(crate) fn set_why_host(&self, host: String) {
        *self.why_host.borrow_mut() = host;
    }

    pub(crate) fn why_host(&self) -> String {
        self.why_host.borrow().clone()
    }

    pub(crate) fn why_trace(&self) -> Option<TraceReport> {
        self.why_trace.borrow().clone()
    }

    pub(crate) fn why_at(&self) -> Option<f64> {
        self.why_at.get()
    }

    pub(crate) fn why_error(&self) -> Option<String> {
        self.why_error.borrow().clone()
    }

    pub(crate) fn why_pending(&self) -> bool {
        self.why_pending.get()
    }

    pub(crate) fn set_why_widgets(&self, entry: gtk::Entry, result_box: gtk::Box) {
        *self.why_entry.borrow_mut() = Some(entry);
        *self.why_result_box.borrow_mut() = Some(result_box);
    }

    pub(crate) fn run_why(self: &Rc<Self>, target: String) {
        let seq = self.why_seq.get().wrapping_add(1);
        self.why_seq.set(seq);
        *self.why_host.borrow_mut() = target.clone();
        *self.why_error.borrow_mut() = None;
        self.why_at.set(None);
        self.why_pending.set(true);
        if let Some(b) = self.why_result_box.borrow().as_ref() {
            crate::views::populate_why_result(b, None, None, None, true);
        }
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let msg = match tablet_core::protocol::request(&Request::Why { target }) {
                Ok(r) => match (r.trace, r.error) {
                    (Some(t), _) => Msg::WhyResult { seq, report: t },
                    (None, Some(e)) => Msg::WhyFailed { seq, error: e },
                    _ => Msg::WhyFailed {
                        seq,
                        error: "no trace returned".into(),
                    },
                },
                Err(e) => Msg::WhyFailed {
                    seq,
                    error: format!("{e:#}"),
                },
            };
            let _ = tx.send_blocking(msg);
        });
    }

    fn focus_in_why(&self) -> bool {
        self.why_entry.borrow().as_ref().is_some_and(|e| {
            gtk::prelude::GtkWindowExt::focus(self.drawer.window())
                .is_some_and(|w| w.is_ancestor(e) || &w == e.upcast_ref::<gtk::Widget>())
        })
    }

    pub(crate) fn current_snap(&self) -> Option<Snapshot> {
        self.snap.borrow().clone()
    }

    pub(crate) fn set_wifi_widgets(
        &self,
        list: gtk::Box,
        radio: kit::SwitchHandle,
        count: gtk::Label,
        filter: gtk::SearchEntry,
    ) {
        *self.wifi_list.borrow_mut() = Some(list);
        *self.wifi_radio.borrow_mut() = Some(radio);
        *self.wifi_count.borrow_mut() = Some(count);
        *self.wifi_filter_entry.borrow_mut() = Some(filter);
    }

    pub(crate) fn sync_wifi_radio(&self, powered: bool, online: bool) {
        if let Some(h) = self.wifi_radio.borrow().as_ref() {
            h.sync(powered, online);
        }
    }

    pub(crate) fn wifi_count_widget(&self) -> Option<gtk::Label> {
        self.wifi_count.borrow().clone()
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

    /// A form to join a network is on screen: Enter is its own.
    fn wifi_form(&self) -> bool {
        self.tab.get() == Tab::Wifi
            && (self.wifi_hidden_open.get() || self.wifi_selected.borrow().is_some())
    }

    /// There is something Esc leaves before it closes the drawer.
    fn nested(&self) -> bool {
        match self.tab.get() {
            Tab::Wifi => {
                self.wifi_hidden_open.get()
                    || self.wifi_selected.borrow().is_some()
                    || !self.wifi_filter.borrow().is_empty()
                    || self.focus_in_filter()
            }
            Tab::Checks => self.focus_in_why(),
            _ => false,
        }
    }

    /// Esc: out of a join form, then out of the filter, or out of the field
    /// for `why`.
    fn step_back(self: &Rc<Self>) {
        self.left_field.set(false);
        if self.tab.get() == Tab::Wifi {
            if self.wifi_hidden_open.get() {
                return self.toggle_hidden_wifi();
            }
            if self.wifi_selected.borrow().is_some() {
                return self.set_wifi_selected(None);
            }
            // Its own handler takes the empty text to the list.
            let filter = self.wifi_filter_entry.borrow().clone();
            if let Some(f) = filter {
                f.set_text("");
            }
        }
        gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
        self.unfocused.set(true);
        self.sync_footer();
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

    pub(crate) fn toggle_egress_reveal(self: &Rc<Self>) {
        if self.egress_ip.borrow().is_some() || self.egress_pending.get() {
            self.egress_ip.borrow_mut().take();
            self.egress_pending.set(false);
            self.built.borrow_mut().clear();
            self.render();
            return;
        }
        self.egress_pending.set(true);
        self.built.borrow_mut().clear();
        self.render();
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
    /// Supports screenshot-only suffixes: `wifi:select=<ssid>`, `wifi:hidden`,
    /// and `checks:why`. Also seeds realistic traffic samples on held tunnels.
    pub fn shoot(
        self: &Rc<Self>,
        out: String,
        snap: Option<Snapshot>,
        tab: Option<String>,
        app: gtk::Application,
    ) {
        let raw_tab = tab.unwrap_or_else(|| "now".into());
        let (base_tab, suffix) = match raw_tab.split_once(':') {
            Some((b, s)) => (b.to_string(), Some(s.to_string())),
            None => (raw_tab, None),
        };
        if let Some(s) = &snap {
            let mut g = self.graphs.borrow_mut();
            for p in s.profiles.iter().filter(|p| p.phase.up()) {
                if let Some(dev) = p
                    .session
                    .as_ref()
                    .map(|x| x.device.as_str())
                    .filter(|d| !d.is_empty())
                {
                    let mut t = Traffic::default();
                    let mut rx_acc: u64 = 0;
                    let mut tx_acc: u64 = 0;
                    t.sample((rx_acc, tx_acc), tablet_core::now() - 37.0);
                    for i in 1..=36u64 {
                        let wave = ((i as f64 * 0.42).sin() * 0.5 + 0.5) * 4_200_000.0;
                        let burst = if i % 9 == 0 { 2_400_000.0 } else { 400_000.0 };
                        let rx = (wave + burst) as u64;
                        let tx = (rx / 4).saturating_add(180_000);
                        rx_acc += rx;
                        tx_acc += tx;
                        t.sample((rx_acc, tx_acc), tablet_core::now() - 37.0 + i as f64);
                    }
                    g.insert(dev.to_string(), t);
                }
            }
        }
        let mut scroll_bottom = false;
        if let Some(suf) = &suffix {
            if let Some(ssid) = suf.strip_prefix("select=") {
                *self.wifi_selected.borrow_mut() = Some(ssid.to_string());
                self.wifi_focus_form.set(false);
            } else if suf == "hidden" {
                self.wifi_hidden_open.set(true);
                self.wifi_focus_form.set(false);
            } else if suf == "bottom" {
                scroll_bottom = true;
            } else if suf == "why" {
                scroll_bottom = true;
                *self.why_host.borrow_mut() = "api.corp.example.com".into();
                self.why_at.set(snap.as_ref().map(|s| s.now - 12.0));
                *self.why_trace.borrow_mut() = Some(TraceReport {
                    target: "api.corp.example.com".into(),
                    host: "api.corp.example.com".into(),
                    exit_code: 0,
                    summary: "Reachable through work (tun0); if failing, it is the service.".into(),
                    stages: vec![
                        TraceStage {
                            stage: "match".into(),
                            ok: Some(true),
                            detail: "zone ~corp.example.com -> profile work".into(),
                        },
                        TraceStage {
                            stage: "dns".into(),
                            ok: Some(true),
                            detail: "10.8.0.10 on tun0".into(),
                        },
                        TraceStage {
                            stage: "addr".into(),
                            ok: Some(true),
                            detail: "10.8.2.40".into(),
                        },
                        TraceStage {
                            stage: "route".into(),
                            ok: Some(true),
                            detail: "tun0 via 10.8.0.1 (held)".into(),
                        },
                        TraceStage {
                            stage: "probe".into(),
                            ok: Some(true),
                            detail: "24 ms TCP ok via tun0".into(),
                        },
                        TraceStage {
                            stage: "verdict".into(),
                            ok: Some(true),
                            detail: "network healthy".into(),
                        },
                    ],
                    ..Default::default()
                });
            }
        }
        *self.snap.borrow_mut() = snap;
        self.show(None, Some(base_tab));
        if scroll_bottom {
            let sw = self.scroll.clone();
            glib::timeout_add_local_once(Duration::from_millis(450), move || {
                let adj = sw.vadjustment();
                adj.set_value((adj.upper() - adj.page_size()).max(0.0));
            });
        }
        self.drawer
            .shoot(out.into(), Duration::from_millis(1200), app);
    }

    /// Says what was just done in the notice line. A first press waiting for
    /// its second is forgotten.
    fn flash(&self, text: &str, error: bool) {
        self.again.borrow_mut().reset();
        self.end_prompt();
        self.say(text, error);
    }

    /// Says what a command did, or why it could not. It comes when it is
    /// done, maybe between a first press and its second.
    fn say(&self, text: &str, error: bool) {
        let (tone, lasts) = if error {
            (Tone::Error, ERROR_FOR)
        } else {
            (Tone::Info, NOTICE_FOR)
        };
        *self.flashed.borrow_mut() = Some((text.to_string(), tone, lasts));
        self.notice.flash(text, tone, lasts);
    }

    /// There is no daemon behind this any more. What is shown stays, as what
    /// it is: the last there was.
    fn lose(self: &Rc<Self>) {
        let mut l = self.live.get();
        let changed = l.stream_ended(tablet_core::now());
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
    /// letter's repeats. Esc steps back, then closes, Tab, Shift+Tab and 1-6 switch tabs,
    /// the arrows move among the buttons (Enter is then the focused one's),
    /// and the letters are Tablet's own.
    fn key(self: &Rc<Self>, p: Press) -> glib::Propagation {
        let nav = p.nav(NavKeys {
            tabs: self.tabs.count(),
            filter: !self.left_field.get()
                && self.tab.get() == Tab::Wifi
                && self.wifi_filter_entry.borrow().is_some(),
            nested: self.nested(),
            ..NavKeys::default()
        });
        if let Some(nav) = nav {
            let to = match nav {
                Nav::Back => {
                    self.step_back();
                    None
                }
                Nav::Close => {
                    self.drawer.close(Close::Escape);
                    None
                }
                Nav::Tab(i) => self.tabs.nth(i),
                Nav::NextTab => self.tabs.step(1),
                Nav::PrevTab => self.tabs.step(-1),
                Nav::Filter => {
                    if let Some(f) = self.wifi_filter_entry.borrow().as_ref() {
                        f.grab_focus();
                    }
                    self.sync_footer();
                    None
                }
            };
            if let Some(t) = to {
                // Straight out of a field, Enter may still be meant for it.
                if p.in_entry
                    || self.wifi_form()
                        && gtk::prelude::GtkWindowExt::focus(self.drawer.window()).is_some()
                {
                    self.left_field.set(true);
                }
                self.set_tab(t);
                self.moved_by_key();
                self.sync_footer();
            }
            return glib::Propagation::Stop;
        }
        // While typing in any entry, let GTK keep Return, BackSpace/Delete repeats, and arrows.
        if p.in_entry {
            if self.left_field.replace(false) {
                self.sync_footer();
            }
            // Held, it would go on into the next field, or submit again.
            if !p.fresh && matches!(p.key, gdk::Key::Return | gdk::Key::KP_Enter) {
                return glib::Propagation::Stop;
            }
            return glib::Propagation::Proceed;
        }
        if matches!(
            p.key,
            gdk::Key::Up | gdk::Key::Down | gdk::Key::Left | gdk::Key::Right
        ) {
            self.left_field.set(false);
            self.unfocused.set(false);
            self.sync_footer();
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
                // Any focused activatable widget keeps Enter regardless of arrow navigation.
                if p.yields_enter(self.drawer.window()) {
                    return glib::Propagation::Proceed;
                }
                if live
                    && !self.wifi_form()
                    && !self.unfocused.get()
                    && let Some(a) = view::primary(&s)
                    && self.settled(&primary_name(&a))
                {
                    self.send(a.request);
                }
            }
            gdk::Key::n if live && !self.left_field.get() => {
                if let Some(a) = s.asks.iter().find(|a| !a.accepted)
                    && self.settled(&format!("ask:{}:no", a.id))
                {
                    self.send(Request::Answer {
                        id: a.id,
                        connect: false,
                    });
                }
            }
            gdk::Key::r if live && !self.left_field.get() => self.reconnect_key(&s),
            gdk::Key::k if live && !self.left_field.get() => self.check(None),
            gdk::Key::w if !self.left_field.get() => {
                self.set_tab(Tab::Wifi);
                self.moved_by_key();
                self.sync_footer();
            }
            _ => return glib::Propagation::Proceed,
        }
        glib::Propagation::Stop
    }

    /// Going to a tab gives Enter back, unless what was typed for a field may
    /// have done it.
    fn moved_by_key(&self) {
        if !self.left_field.get() {
            self.unfocused.set(false);
        }
    }

    /// `r`: reconnects what is in trouble at once, and a tunnel that works
    /// with a second press.
    fn reconnect_key(self: &Rc<Self>, s: &Snapshot) {
        let Some((name, ask_first)) = view::reconnect_key(s) else {
            return;
        };
        if ask_first && (self.just_pressed(&name) || !self.pressed_again(&name, "Press r again")) {
            return;
        }
        self.send(Request::Reconnect {
            profile: Some(name),
        });
    }

    /// Press-again confirmation helper for any keyed action (reconnect, forget, disable Wi-Fi).
    pub(crate) fn confirm_again(&self, key: &str, prompt: &str) -> bool {
        let now = Instant::now();
        if self.again.borrow_mut().press(key, now) {
            self.end_prompt();
            return true;
        }
        self.first_press.set(Some(now));
        self.prompt(prompt);
        false
    }

    /// Says what a second press would do, where the keys are listed: a line
    /// at the top would push the button out from under the pointer.
    fn prompt(&self, text: &str) {
        // What is said above goes on while the second press may come: taken
        // away now, it would pull the button up from under the pointer.
        if let Some((said, tone, lasts)) = self.flashed.borrow().as_ref()
            && self.notice.widget().is_visible()
            && self.notice.widget().text() == said.as_str()
        {
            let lasts = (*lasts).max(NOTICE_FOR + Duration::from_secs(1));
            self.notice.flash(said, *tone, lasts);
        }
        let b = &self.footer_box;
        if !self.prompting.replace(true) {
            // With its padding and border, or the panel shrinks by them and
            // moves the button away next to a bottom bar.
            let tall = b
                .compute_bounds(b)
                .map_or(b.height(), |r| r.height().ceil() as i32);
            b.set_size_request(-1, tall);
        }
        clear(b);
        let l = kit::ellipsized(text, &["prompt"], gtk::pango::EllipsizeMode::Middle);
        l.set_xalign(0.0);
        b.append(&l);
    }

    /// Lists the keys again.
    fn end_prompt(&self) {
        if self.prompting.replace(false) {
            self.footer_box.set_size_request(-1, -1);
            self.last_hints.borrow_mut().clear();
            if let Some(s) = self.snap.borrow().as_ref() {
                self.render_footer(s);
            }
        }
    }

    /// Whether reconnecting a tunnel that works was asked for twice. Asks for
    /// the second time when not.
    fn pressed_again(self: &Rc<Self>, name: &str, how: &str) -> bool {
        self.confirm_again(name, &format!("{how} to reconnect {name}"))
    }

    /// The press before this one was so short ago that they are one.
    pub(crate) fn just_pressed(&self, name: &str) -> bool {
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

    /// A button that is not where it was before the last rebuild came to
    /// its place with that rebuild: another was under the pointer until then.
    fn note_places(&self) {
        // On screen, not in the panel: next to a bottom bar what is added
        // below a button moves it, and what is added above does not.
        fn walk(
            w: &gtk::Widget,
            panel: &gtk::Box,
            origin: (f64, f64),
            old: &HashMap<String, (i32, i32)>,
            out: &mut HashMap<String, (i32, i32)>,
        ) {
            let mut child = w.first_child();
            while let Some(c) = child {
                let name = c.widget_name();
                if name.contains(':') {
                    if c.width() == 0 {
                        // Not laid out yet: two rebuilds came in one frame.
                        if let Some(at) = old.get(name.as_str()) {
                            out.insert(name.to_string(), *at);
                        }
                    } else if let Some(at) = c.compute_point(panel, &gtk::graphene::Point::zero()) {
                        let (x, y) = (f64::from(at.x()) + origin.0, f64::from(at.y()) + origin.1);
                        out.insert(name.to_string(), (x.round() as i32, y.round() as i32));
                    }
                }
                walk(&c, panel, origin, old, out);
                child = c.next_sibling();
            }
        }
        let mut now = HashMap::new();
        let rect = self.drawer.stage().rect();
        let old = self.places.take();
        for root in [&self.ask, &self.content] {
            walk(
                root.upcast_ref(),
                &self.panel,
                (rect.x, rect.y),
                &old,
                &mut now,
            );
        }
        self.places.replace(now);
        let Some(rebuilt) = self.rebuilt_at.get() else {
            return;
        };
        let mut since = self.since.borrow_mut();
        for (name, at) in self.places.borrow().iter() {
            // Not there at all until then, as when a network is back.
            if old.get(name) != Some(at)
                && let Some(s) = since.get_mut(name)
            {
                *s = (*s).max(rebuilt);
            }
        }
    }

    /// Notes where everything is, before a rebuild moves it.
    pub(crate) fn before_rebuild(&self) {
        self.note_places();
        self.rebuilt_at.set(Some(Instant::now()));
    }

    /// A first press is waiting for its second: a press on another button
    /// takes it back, and does nothing else.
    pub(crate) fn cancels_first_press(&self, key: Option<&str>) -> bool {
        let other = self
            .again
            .borrow()
            .armed(Instant::now())
            .is_some_and(|k| Some(k) != key);
        if other {
            self.flash("Nothing done", false);
        }
        other
    }

    /// `name` has been on offer long enough to be what a press was for.
    pub(crate) fn settled(&self, name: &str) -> bool {
        if !name.starts_with(PRIMARY) {
            self.note_places();
        }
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

    /// Where a tab starts, stopping a wheel's scroll that is still running
    /// (switching kinetic scrolling off is what cancels it).
    fn scroll_to_top(&self) {
        self.scroll.set_kinetic_scrolling(false);
        self.scroll.vadjustment().set_value(0.0);
        self.scroll.set_kinetic_scrolling(true);
    }

    fn set_tab(self: &Rc<Self>, tab: Tab) {
        self.tabs.select(tab);
        if self.tab.replace(tab) != tab {
            self.scroll_to_top();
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
                    me.scroll_to_top();
                    // A minute with a hole in it is not a minute.
                    let now = tablet_core::now();
                    me.graphs.borrow_mut().retain(|_, t| now - t.at < 5.0);
                }
                // Open already: on the tab asked for, if any.
                Opening::Again => {
                    if let Some(t) = asked
                        && me.tab.replace(t) != t
                    {
                        me.scroll_to_top();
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
        if self.again.borrow().armed(Instant::now()).is_none() {
            self.end_prompt();
        }
        let now = tablet_core::now();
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
                    g.entry(dev.clone()).or_default().sample(b, now);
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
        self.rebuilding.set(true);
        self.render_body(&s);
        self.rebuilding.set(false);
        self.render_footer(&s);
    }

    fn render_body(self: &Rc<Self>, s: &Snapshot) {
        self.render_header(s);
        self.render_notice();
        let primary = view::primary(s).map(|a| primary_name(&a));
        self.since
            .borrow_mut()
            .retain(|n, _| !n.starts_with(PRIMARY) || Some(n) == primary.as_ref());
        if let Some(n) = &primary {
            self.offer(n);
        }
        self.tabs.select(self.tab.get());
        self.tabs.set_badge(Tab::Doctor, None, s.doctor.broken());
        let checks_failed = view::checks_failed_count(s);
        self.tabs.set_badge(
            Tab::Checks,
            (checks_failed > 0).then_some(checks_failed),
            checks_failed > 0,
        );
        // Always keep agent requests up to date even while a Wi-Fi form or
        // filter entry is active so requests are never hidden behind a form.
        let ask_sig = ask_signature(s);
        let mut ask_changed = false;
        if *self.built_ask.borrow() != ask_sig {
            ask_changed = true;
            self.before_rebuild();
            *self.built_ask.borrow_mut() = ask_sig;
            let focused_ask = gtk::prelude::GtkWindowExt::focus(self.drawer.window())
                .map(|w| w.widget_name().to_string())
                .filter(|n| n.starts_with("ask:"));
            self.ask_tickers.borrow_mut().clear();
            self.drawn.borrow_mut().retain(|n| !n.starts_with("ask:"));
            self.render_ask(s);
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
        let sig = signature(s, self.tab.get());
        let mut dropped_focused_form = false;
        if self.tab.get() == Tab::Wifi && !self.built.borrow().is_empty() {
            if self.wifi_selected.borrow().is_some() {
                let nets = &s.network.wifi.networks;
                let now_connected = nets.iter().any(|n| self.is_wifi_selected(n) && n.connected);
                let in_scan = nets.iter().any(|n| self.is_wifi_selected(n));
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
            if self.wifi_hidden_open.get() && self.wifi_selected.borrow().is_none() {
                // The hidden form sits outside wifi_list, so scan results and
                // the radio switch can still update in place safely.
                if *self.built.borrow() != sig
                    && s.network.wifi.backend != "none"
                    && self.wifi_list.borrow().is_some()
                {
                    *self.built.borrow_mut() = sig;
                    crate::views::refresh_wifi_in_place(self, s);
                    self.tick();
                    return;
                }
                self.sync_wifi_radio(s.network.wifi.powered, self.is_online());
                if ask_changed {
                    self.tick();
                }
                return;
            }
            if self.wifi_selected.borrow().is_some() {
                self.sync_wifi_radio(s.network.wifi.powered, self.is_online());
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
                    crate::views::refresh_wifi_in_place(self, s);
                    self.tick();
                    return;
                } else if *self.built.borrow() == sig {
                    self.sync_wifi_radio(s.network.wifi.powered, self.is_online());
                    if ask_changed {
                        self.tick();
                    }
                    return;
                }
            }
        }
        // Keep `tablet why` input intact while refreshing the cards above it live.
        if self.tab.get() == Tab::Checks && !self.built.borrow().is_empty() && self.focus_in_why() {
            if *self.built.borrow() != sig
                && let Some(cards_box) = self.checks_cards_box.borrow().clone()
            {
                *self.built.borrow_mut() = sig;
                self.tickers.borrow_mut().clear();
                self.drawn
                    .borrow_mut()
                    .retain(|n| n.starts_with("ask:") || n.starts_with("checks:why:"));
                clear(&cards_box);
                self.populate_checks_cards(&cards_box, s);
                let drawn = self.drawn.borrow();
                self.since
                    .borrow_mut()
                    .retain(|n, _| n.starts_with(PRIMARY) || drawn.contains(n));
                self.tick();
                return;
            }
            if ask_changed {
                self.tick();
            }
            return;
        }
        if *self.built.borrow() == sig {
            if ask_changed {
                self.tick();
            }
            return;
        }
        *self.built.borrow_mut() = sig;
        self.before_rebuild();
        let focus_w = gtk::prelude::GtkWindowExt::focus(self.drawer.window());
        // Also on the way to another tab: the form is still open after it.
        self.stash_wifi_pw_draft();
        if self.tab.get() == Tab::Wifi {
            // Typing goes on in the new form. Without the focus its letters
            // would be the drawer's keys.
            let typing = self.wifi_pw.borrow().as_ref().is_some_and(|pw| {
                focus_w
                    .as_ref()
                    .is_some_and(|w| w.is_ancestor(pw) || w == pw.upcast_ref::<gtk::Widget>())
            });
            if typing && self.wifi_selected.borrow().is_some() {
                self.wifi_focus_form.set(true);
            }
        }
        let filter_at = self
            .wifi_filter_entry
            .borrow()
            .as_ref()
            .filter(|_| self.focus_in_filter())
            .map(|e| {
                // Its own signal comes a moment after the last letter.
                self.set_wifi_filter_raw(e.text().to_string());
                e.position()
            });
        let why_at = self
            .why_entry
            .borrow()
            .as_ref()
            .filter(|_| self.focus_in_why())
            .map(|e| e.position());
        let typing_hidden = focus_w
            .clone()
            .and_then(|w| w.downcast::<gtk::Text>().ok())
            .filter(|w| {
                self.wifi_hidden_form
                    .borrow()
                    .as_ref()
                    .is_some_and(|(form, _)| w.is_ancestor(form))
            });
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
        self.wifi_count.borrow_mut().take();
        self.wifi_filter_entry.borrow_mut().take();
        self.wifi_pw.borrow_mut().take();
        self.wifi_auto.borrow_mut().take();
        self.why_entry.borrow_mut().take();
        self.why_result_box.borrow_mut().take();
        self.checks_cards_box.borrow_mut().take();
        self.drawn.borrow_mut().retain(|n| n.starts_with("ask:"));
        if had_content_focus {
            // Clear focus before clearing children so GTK4 cannot keep a removed GtkText
            // or auto-move focus onto a neighbor during unparenting.
            gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
        }
        clear(&self.content);
        match self.tab.get() {
            Tab::Now => self.render_now(s),
            Tab::Wifi => crate::views::render_wifi(self, &self.content, s),
            Tab::Map => crate::views::render_map(self, &self.content, s, &self.cfg.borrow()),
            Tab::Checks => self.render_checks(s),
            Tab::Doctor => self.render_doctor(s),
            Tab::History => self.render_history(s),
        }
        // The focus goes back without taking the list back to it: the wheel
        // may have gone elsewhere since.
        self.scroll_to_focus(false);
        if let Some(t) = typing_hidden.filter(|t| t.is_ancestor(&self.content)) {
            t.grab_focus_without_selecting();
        }
        let in_editable = || {
            gtk::prelude::GtkWindowExt::focus(self.drawer.window()).is_some_and(|w| {
                w.is_ancestor(&self.content)
                    && (w.is::<gtk::Editable>()
                        || w.ancestor(gtk::Editable::static_type()).is_some())
            })
        };
        // Unless a form that just opened has it.
        if !in_editable() {
            if let (Some(at), Some(e)) = (filter_at, self.wifi_filter_entry.borrow().as_ref()) {
                e.grab_focus();
                e.set_position(at);
            }
            if let (Some(at), Some(e)) = (why_at, self.why_entry.borrow().as_ref()) {
                e.grab_focus();
                e.set_position(at);
            }
        }
        let now_in_editable = in_editable();
        if dropped_focused_form || filter_at.is_some() && !now_in_editable {
            // It went under the typing, which may go on.
            gtk::prelude::GtkWindowExt::set_focus(self.drawer.window(), None::<&gtk::Widget>);
            self.unfocused.set(true);
            self.left_field.set(true);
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
        self.scroll_to_focus(true);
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
    }

    pub(crate) fn sync_footer(&self) {
        if let Some(s) = self.snap.borrow().as_ref() {
            self.render_footer(s);
        }
    }

    fn render_footer(&self, s: &Snapshot) {
        if self.prompting.get() {
            return;
        }
        // Wrapping key-cap pairs tailored to the active tab and form state.
        let mut hints = match self.live.get().lost {
            Some(_) => vec![("1-6", "tabs"), ("Esc", "close")],
            None => view::hints_for_tab(s, self.tab.get().slug()),
        };
        if self.wifi_form() || self.unfocused.get() {
            hints.retain(|(k, _)| *k != "Enter");
        }
        if self.left_field.get() {
            hints.retain(|(k, _)| !matches!(*k, "n" | "r" | "k" | "w" | "/"));
        }
        if self.nested()
            && let Some(esc) = hints.iter_mut().find(|(k, _)| *k == "Esc")
        {
            esc.1 = "back";
        }
        if *self.last_hints.borrow() != hints {
            clear(&self.footer_box);
            self.footer_box.append(&kit::footer_hints(&hints));
            *self.last_hints.borrow_mut() = hints;
        }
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
        let c = kit::card(Some(Status::Caution), Emphasis::Tint);
        let elapsed = widgets::label("", &["k-label", "k-caution", "num"]);
        let at = a.at;
        self.ask_tickers.borrow_mut().push(Ticker {
            label: elapsed.clone(),
            text: Box::new(move |now| span(now - at)),
        });
        c.append(&kit::heading(
            "AGENT ASKING",
            Some(elapsed.upcast_ref()),
            Some(Status::Caution),
        ));
        let who = if a.requester.is_empty() {
            "An agent"
        } else {
            &a.requester
        };
        c.append(&wrapped(&format!("{who} wants {}", a.profile), &["title"]));
        if s.network.is_captive() {
            c.append(&kit::mark_row(
                Mark::Warn,
                "Sign in to the network portal first",
                "portal",
                Some(Status::Burn),
            ));
        }
        if !a.command.is_empty() {
            let well = gtk::Box::new(gtk::Orientation::Vertical, 0);
            well.add_css_class("k-cmd-well");
            well.append(&bounded(&format!("$ {}", a.command), &["mono"]));
            c.append(&well);
        }
        if !a.cwd.is_empty() {
            let cwd = label(&format!("in {}", tilde(&a.cwd)), &["dim", "k-sub"]);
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
                &["dim", "reason"],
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
            let key = match &act {
                // Also when it went stale since and one press is enough.
                Act::Send(Request::Reconnect { profile: Some(p) }) => Some(p.as_str()),
                _ => None,
            };
            if d.cancels_first_press(key) {
                return;
            }
            match &act {
                // A double click is one press.
                Act::Send(Request::Reconnect { profile: Some(p) })
                    if confirm && (d.just_pressed(p) || !d.pressed_again(p, "Press again")) => {}
                Act::Send(req) => {
                    if key.is_some() {
                        d.again.borrow_mut().reset();
                        d.end_prompt();
                    }
                    d.send(req.clone());
                }
                Act::Check(p) => d.check(Some(p.clone())),
                Act::Copy(text) => {
                    w.clipboard().set_text(text);
                    d.flash(&format!("Copied: {text}"), false);
                }
            }
        });
        w
    }

    /// Safety-guarded network action button sharing settle timing, offline
    /// disablement, and optional press-again confirmation with `button()`.
    pub(crate) fn net_button(
        self: &Rc<Self>,
        name: &str,
        text: &str,
        req: Request,
        primary: bool,
        confirm: Option<(&str, &str)>,
    ) -> gtk::Button {
        let w = gtk::Button::with_label(text);
        w.set_widget_name(name);
        w.set_focus_on_click(false);
        w.set_sensitive(self.live.get().lost.is_none());
        if primary {
            w.add_css_class("primary");
        }
        self.drawn.borrow_mut().insert(name.to_string());
        self.offer(name);
        let me = Rc::downgrade(self);
        let name = name.to_string();
        let confirm = confirm.map(|(k, p)| (k.to_string(), p.to_string()));
        w.connect_clicked(move |_| {
            let Some(d) = me.upgrade() else { return };
            if !d.settled(&name) || d.cancels_first_press(confirm.as_ref().map(|(k, _)| k.as_str()))
            {
                return;
            }
            if let Some((ck, cp)) = &confirm
                && (d.just_pressed(ck) || !d.confirm_again(ck, cp))
            {
                return;
            }
            // The second of two quick clicks does not ask twice.
            d.since.borrow_mut().insert(name.clone(), Instant::now());
            d.send(req.clone());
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
            let c = kit::card(None, Emphasis::Quiet);
            c.append(&wrapped(
                "The config cannot be used, so there are no profiles. Fix what it says above; it is read again when you save it.",
                &[],
            ));
            self.content.append(&c);
        } else if s.profiles.is_empty() {
            let c = kit::card(None, Emphasis::Quiet);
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
            let c = kit::card(None, Emphasis::Quiet);
            c.append(&kit::heading("SESSION WITHOUT A PROFILE", None, None));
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
            let c = kit::card(None, Emphasis::Quiet);
            c.append(&kit::heading("OFF", None, None));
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
        let degraded = p.phase == Phase::Held && p.health.degraded();
        let ptone = if degraded {
            Status::Caution
        } else {
            phase_tone(p.phase)
        };
        let emphasis = if p.phase.trouble() || degraded {
            Emphasis::Tint
        } else if p.phase.up() || p.phase == Phase::SignIn {
            Emphasis::Outline
        } else {
            Emphasis::Quiet
        };
        let c = kit::card(Some(ptone), emphasis);
        let name = if p.default {
            format!("{} \u{b7} DEFAULT", p.name.to_uppercase())
        } else {
            p.name.to_uppercase()
        };
        let phase_txt = if degraded {
            "DEGRADED".to_string()
        } else {
            p.phase.label().to_uppercase()
        };
        let phase_pill = kit::badge(&phase_txt, Some(ptone));
        c.append(&kit::heading(
            &name,
            Some(phase_pill.upcast_ref()),
            Some(ptone),
        ));

        if let Some(text) = view::headline(p, tablet_core::now()) {
            let big = kit::label(&text, &["big", kit::tone_class(Some(ptone))]);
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
                c.append(&kit::label(
                    &bits.join(" \u{b7} "),
                    &["dim", "mono", "k-sub"],
                ));
            }
        } else if p.phase == Phase::Off {
            let file = label(&p.ovpn, &["dim", "mono", "k-sub"]);
            file.set_ellipsize(gtk::pango::EllipsizeMode::Start);
            file.set_tooltip_text(Some(&p.ovpn));
            c.append(&file);
        }

        // Semantic zone + apply_dns badges when configured/active.
        if let Some(pcfg) = self.cfg.borrow().profile(&p.name) {
            let mut chips: Vec<gtk::Widget> = vec![];
            for z in &pcfg.zones {
                let txt = if z.starts_with('~') {
                    z.clone()
                } else {
                    format!("~{z}")
                };
                chips.push(
                    kit::badge(
                        &txt,
                        Some(if p.phase.up() {
                            Status::Frost
                        } else {
                            Status::Idle
                        }),
                    )
                    .upcast(),
                );
            }
            if p.checks.as_ref().is_some_and(|ch| ch.dns_applied) {
                chips.push(kit::badge("apply_dns \u{2713}", Some(Status::Go)).upcast());
            }
            if !chips.is_empty() {
                c.append(&kit::badge_row(chips));
            }
        }

        if let Some(r) = &p.reason
            && p.phase != Phase::Held
        {
            c.append(&wrapped(r, &["reason", kit::tone_class(Some(ptone))]));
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
                (Some(f), _, _) => Some((f, "k-caution")),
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

        // Framed traffic well + proof line while there is a device to read.
        if let Some(dev) = p
            .session
            .as_ref()
            .map(|x| x.device.clone())
            .filter(|d| !d.is_empty())
            && p.phase.up()
        {
            let gwell = gtk::Box::new(gtk::Orientation::Vertical, 3);
            gwell.add_css_class("k-graph-well");
            let gtop = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            let rx_l = kit::label("", &["num", "mono", "k-frost", "k-sub"]);
            let tx_l = kit::label("", &["num", "mono", "k-go", "k-sub"]);
            let peak_l = kit::label("", &["num", "mono", "dim", "peak"]);
            peak_l.set_hexpand(true);
            peak_l.set_xalign(1.0);
            gtop.append(&rx_l);
            gtop.append(&tx_l);
            gtop.append(&peak_l);
            gwell.append(&gtop);
            gwell.append(&self.graph(&dev, p.phase.trouble()));
            c.append(&gwell);

            let (g1, d1) = (self.graphs.clone(), dev.clone());
            self.tickers.borrow_mut().push(Ticker {
                label: rx_l,
                text: Box::new(move |_| {
                    let (i, _) = g1.borrow().get(&d1).map(|t| t.latest()).unwrap_or_default();
                    format!("\u{2193} {}", rate(i))
                }),
            });
            let (g2, d2) = (self.graphs.clone(), dev.clone());
            self.tickers.borrow_mut().push(Ticker {
                label: tx_l,
                text: Box::new(move |_| {
                    let (_, o) = g2.borrow().get(&d2).map(|t| t.latest()).unwrap_or_default();
                    format!("\u{2191} {}", rate(o))
                }),
            });
            let (g3, d3) = (self.graphs.clone(), dev.clone());
            self.tickers.borrow_mut().push(Ticker {
                label: peak_l,
                text: Box::new(move |_| {
                    g3.borrow()
                        .get(&d3)
                        .map(|t| t.peak())
                        .filter(|pk| *pk > 0.0)
                        .map(|pk| format!("peak {} \u{b7} 60s", rate(pk)))
                        .unwrap_or_else(|| "60s".into())
                }),
            });

            // Proof mark row directly below graph.
            let quiet = p.silent_for;
            let checked = p.checks.as_ref().map(|ch| {
                (
                    ch.at,
                    ch.probes.len(),
                    ch.failed(),
                    ch.dns_missing.is_empty() && ch.dns_error.is_none(),
                )
            });
            let (pmark, ptxt, pright, pr_tone) = match (quiet, checked) {
                (Some(q), _) => (
                    Mark::Warn,
                    format!("server silent {}", span(q)),
                    "stale".to_string(),
                    Some(Status::Caution),
                ),
                (None, Some((_, n, f, dns_ok))) if n > 0 && f == 0 => (
                    Mark::Ok,
                    format!("{n}/{n} probes ok"),
                    if dns_ok {
                        "DNS ok".into()
                    } else {
                        "DNS issue".into()
                    },
                    Some(if dns_ok { Status::Go } else { Status::Caution }),
                ),
                (None, Some((_, n, f, _))) if n > 0 => (
                    Mark::Fail,
                    format!("{}/{n} probes ok ({f} failed)", n - f),
                    "degraded".into(),
                    Some(Status::Stop),
                ),
                _ => (Mark::Note, "not checked yet".into(), String::new(), None),
            };
            let prow = kit::mark_row(pmark, &ptxt, &pright, pr_tone);
            if let (None, Some((at, n, f, _))) = (quiet, checked)
                && n > 0
                && f == 0
                && let Some(mid) = prow
                    .first_child()
                    .and_then(|w| w.next_sibling())
                    .and_then(|w| w.downcast::<gtk::Label>().ok())
            {
                self.tickers.borrow_mut().push(Ticker {
                    label: mid,
                    text: Box::new(move |now| {
                        format!("{n}/{n} probes ok \u{b7} {}", ago(now - at))
                    }),
                });
            }
            c.append(&prow);
        }

        if let Some(b) = self.profile_buttons(s, p) {
            c.append(&b);
        }
        c
    }

    /// Dual-series traffic sparkline inside a bordered well: horizontal gridlines,
    /// RX filled/stroked in `ink.frost` (or `ink.stop` when trouble), TX stroked
    /// in `ink.go` at 0.92 alpha (>= 3:1 across all 8 palettes).
    fn graph(&self, dev: &str, trouble: bool) -> gtk::DrawingArea {
        let area = gtk::DrawingArea::new();
        area.set_content_height(46);
        area.set_hexpand(true);
        let g = self.graphs.clone();
        let dev = dev.to_string();
        area.set_draw_func(move |area, cr, w, h| {
            let (w, h) = (w as f64, h as f64);
            let ink = Ink::of(area);
            let rx_col = if trouble { ink.stop } else { ink.frost };
            let tx_col = ink.go;

            // Subtle horizontal gridlines + baseline.
            cr.set_line_width(1.0);
            cr.set_source_rgba(ink.border.0, ink.border.1, ink.border.2, 0.30);
            for frac in [0.25, 0.5, 0.75] {
                let gy = (h * frac).round() + 0.5;
                cr.move_to(0.0, gy);
                cr.line_to(w, gy);
                let _ = cr.stroke();
            }
            cr.set_source_rgba(ink.border.0, ink.border.1, ink.border.2, 0.55);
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
            let step = w / (pts.len() - 1).max(1) as f64;
            let y = |v: f64| h - 1.5 - (v / top) * (h - 4.0);

            // RX area fill.
            cr.move_to(0.0, h - 1.0);
            for (i, (rx, _)) in pts.iter().enumerate() {
                cr.line_to(step * i as f64, y(*rx));
            }
            cr.line_to(w, h - 1.0);
            cr.close_path();
            cr.set_source_rgba(rx_col.0, rx_col.1, rx_col.2, 0.20);
            let _ = cr.fill();

            // RX stroke.
            cr.set_line_width(1.65);
            cr.set_source_rgba(rx_col.0, rx_col.1, rx_col.2, 0.96);
            for (i, (rx, _)) in pts.iter().enumerate() {
                let x = step * i as f64;
                if i == 0 {
                    cr.move_to(x, y(*rx));
                } else {
                    cr.line_to(x, y(*rx));
                }
            }
            let _ = cr.stroke();

            // TX stroke (second distinct color, high contrast on light & dark).
            cr.set_line_width(1.4);
            cr.set_source_rgba(tx_col.0, tx_col.1, tx_col.2, 0.92);
            for (i, (_, tx)) in pts.iter().enumerate() {
                let x = step * i as f64;
                if i == 0 {
                    cr.move_to(x, y(*tx));
                } else {
                    cr.line_to(x, y(*tx));
                }
            }
            let _ = cr.stroke();
        });
        self.areas.borrow_mut().push(area.clone());
        area
    }

    fn render_checks(self: &Rc<Self>, s: &Snapshot) {
        let cards_box = gtk::Box::new(gtk::Orientation::Vertical, 10);
        self.populate_checks_cards(&cards_box, s);
        self.content.append(&cards_box);
        *self.checks_cards_box.borrow_mut() = Some(cards_box);
        self.content.append(&crate::views::checks_why_card(self));
    }

    fn populate_checks_cards(self: &Rc<Self>, target: &gtk::Box, s: &Snapshot) {
        let cfg = self.cfg.borrow().clone();
        // Urgency order: failures first, probe matrix, VPN DNS/transport, counters, resolver.
        if let Some(trouble) = crate::views::checks_trouble_card(s, &cfg) {
            target.append(&trouble);
        }
        if let Some(matrix) = crate::views::checks_probe_matrix(s, &cfg) {
            target.append(&matrix);
        }
        let up: Vec<&ProfileView> = s
            .profiles
            .iter()
            .filter(|p| p.phase != Phase::Off)
            .collect();
        for p in &up {
            let c = kit::card(None, Emphasis::Quiet);
            let when_l = widgets::label("", &["k-label", "num"]);
            let at = p.checks.as_ref().map(|ch| ch.at);
            self.tickers.borrow_mut().push(Ticker {
                label: when_l.clone(),
                text: Box::new(move |now| match at {
                    Some(a) => format!("CHECKED {}", ago(now - a).to_uppercase()),
                    None => "NOT CHECKED YET".into(),
                }),
            });
            c.append(&kit::heading(
                &format!("{} \u{b7} DNS & TRANSPORT", p.name.to_uppercase()),
                Some(when_l.upcast_ref()),
                None,
            ));
            if let Some(ch) = &p.checks
                && let Some(dev) = p
                    .session
                    .as_ref()
                    .map(|x| x.device.as_str())
                    .filter(|d| !d.is_empty())
            {
                c.append(&kit::section_kicker(&format!(
                    "DNS ON {}",
                    dev.to_uppercase()
                )));
                match &ch.dns {
                    Some(dns) => {
                        let missing = |what: &str| ch.dns_missing.iter().any(|m| m.contains(what));
                        for (have, what, right) in [
                            (&dns.servers, "resolver", "resolvers"),
                            (&dns.domains, "zone", "domains"),
                        ] {
                            if !have.is_empty() {
                                c.append(&kit::mark_row(
                                    if missing(what) { Mark::Fail } else { Mark::Ok },
                                    &have.join(" "),
                                    right,
                                    None,
                                ));
                            }
                        }
                        for m in &ch.dns_missing {
                            c.append(&kit::mark_row(
                                Mark::Fail,
                                &format!("missing {m}"),
                                "",
                                None,
                            ));
                        }
                        if dns.servers.is_empty()
                            && dns.domains.is_empty()
                            && ch.dns_missing.is_empty()
                        {
                            c.append(&kit::label("nothing set, and nothing expected", &["dim"]));
                        }
                        if ch.dns_applied {
                            c.append(&kit::badge_row([kit::badge(
                                "apply_dns \u{2713}",
                                Some(Status::Go),
                            )
                            .upcast()]));
                        }
                        if let Some(e) = &ch.dns_error {
                            c.append(&wrapped(e, &["reason", "k-stop"]));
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
            if let Some(sess) = &p.session {
                let kt = sess.stat("KEEPALIVE_TIMEOUT");
                let rc = sess.stat("N_RECONNECT");
                let af = sess.stat("AUTH_FAILED");
                let rows = [
                    ("Bytes in / out", traffic(sess), None),
                    (
                        "Server",
                        match (p.silent_for, p.phase) {
                            (Some(q), _) => format!("silent {}", span(q)),
                            (None, Phase::Held) => "talking".into(),
                            _ => "idle".into(),
                        },
                        match (p.silent_for, p.phase) {
                            (Some(_), _) => Some(Status::Stop),
                            (None, Phase::Held) => Some(Status::Go),
                            _ => None,
                        },
                    ),
                    (
                        "Keepalive / reconn",
                        format!("{kt} / {rc}"),
                        (kt > 0).then_some(Status::Caution),
                    ),
                ];
                let kv = kit::kv(&rows);
                // The traffic moves on its own, so that it never takes the
                // tab (and what is focused in it) down with it.
                if let Some(label) = kv.child_at(1, 0).and_downcast::<gtk::Label>() {
                    let (me, name) = (Rc::downgrade(self), p.name.clone());
                    self.tickers.borrow_mut().push(Ticker {
                        label,
                        text: Box::new(move |_| {
                            me.upgrade()
                                .and_then(|d| {
                                    let s = d.snap.borrow();
                                    let x = s.as_ref()?.profile(&name)?.session.as_ref()?;
                                    Some(traffic(x))
                                })
                                .unwrap_or_default()
                        }),
                    });
                }
                c.append(&kv);
                if af > 0 {
                    c.append(&kit::mark_row(
                        if p.phase.up() { Mark::Note } else { Mark::Fail },
                        "server refused a sign-in",
                        "AUTH_FAILED",
                        Some(Status::Stop),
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
            target.append(&c);
        }
        if up.is_empty() && s.network.lan.is_none() {
            let c = kit::card(None, Emphasis::Quiet);
            c.append(&wrapped("Nothing is connected. Checks run after a tunnel or link comes up, every couple of minutes, after a resume, and when you press k.", &["dim"]));
            target.append(&c);
        }
        if let Some(counters) = crate::views::checks_counters_card(self, s) {
            target.append(&counters);
        }
        target.append(&crate::views::checks_resolved_card(s));
    }

    fn render_doctor(self: &Rc<Self>, s: &Snapshot) {
        let d = &s.doctor;
        let (state, tone, emphasis) = if d.unsupported.is_some() {
            ("NO DRIVER", Status::Idle, Emphasis::Quiet)
        } else if d.not_installed {
            ("NOT FOUND", Status::Stop, Emphasis::Tint)
        } else if d.broken() {
            ("BROKEN", Status::Stop, Emphasis::Tint)
        } else if !d.outdated.is_empty() {
            ("OUTDATED", Status::Caution, Emphasis::Tint)
        } else if d.checked == 0 {
            ("NOT CHECKED", Status::Idle, Emphasis::Quiet)
        } else {
            ("FINE", Status::Go, Emphasis::Quiet)
        };
        let c = kit::card(Some(tone), emphasis);
        let pill = kit::badge(state, Some(tone));
        c.append(&kit::heading("OPENVPN3", Some(pill.upcast_ref()), None));
        c.append(&wrapped(&d.summary(), &[]));
        if d.at > 0.0 {
            c.append(&kit::label(
                &format!("looked {}", when(d.at, s.now)),
                &["dim", "k-sub"],
            ));
        }
        for (bin, lib) in &d.missing {
            let short = bin.rsplit('/').next().unwrap_or(bin);
            c.append(&kit::mark_row(Mark::Fail, lib, short, Some(Status::Stop)));
        }
        if d.broken() {
            c.append(&wrapped(
                "A library openvpn3 was built against is gone, usually after a system update. Rebuild or reinstall openvpn3; an AUR build needs `paru -S --rebuild openvpn3`.",
                &["dim"],
            ));
        }
        for svc in &d.outdated {
            c.append(&kit::mark_row(
                Mark::Warn,
                svc,
                "old binary",
                Some(Status::Caution),
            ));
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

        let cfgc = kit::card(None, Emphasis::Quiet);
        cfgc.append(&kit::heading("SETUP", None, None));
        match &s.config_error {
            Some(e) => cfgc.append(&kit::mark_row(Mark::Fail, e, "config", Some(Status::Stop))),
            None => cfgc.append(&kit::mark_row(
                Mark::Ok,
                &format!(
                    "{} profile{}",
                    s.profiles.len(),
                    if s.profiles.len() == 1 { "" } else { "s" }
                ),
                "config",
                None,
            )),
        }
        cfgc.append(&kit::mark_row(
            if s.openvpn3 { Mark::Ok } else { Mark::Note },
            if s.openvpn3 {
                "session manager running"
            } else {
                "session manager idle (starts with a session)"
            },
            "",
            None,
        ));
        self.content.append(&cfgc);
        self.content
            .append(&crate::views::doctor_network_card(s, &self.cfg.borrow()));
    }

    fn render_history(&self, s: &Snapshot) {
        let c = kit::card(None, Emphasis::Quiet);
        let badge = kit::badge("NEWEST FIRST", Some(Status::Idle));
        c.append(&kit::heading(
            "WHAT HAPPENED",
            Some(badge.upcast_ref()),
            None,
        ));
        if s.history.is_empty() {
            c.append(&kit::label("Nothing yet.", &["dim"]));
        }
        let mut last_day: Option<String> = None;
        for e in &s.history {
            let title = day_heading(e.at, s.now);
            if last_day.as_deref() != Some(title.as_str()) {
                last_day = Some(title.clone());
                c.append(&kit::label(&title, &["k-day-sep"]));
            }
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 7);
            let tone = match e.what.as_str() {
                "recovered" | "repaired" | "link_up" | "portal_cleared" => Status::Go,
                "connected" | "reconnected" => Status::Frost,
                "stale" | "portal" => Status::Burn,
                "failed" | "dropped" | "broken" | "link_down" => Status::Stop,
                "reconnecting" | "signin" | "link_degraded" => Status::Caution,
                _ => Status::Idle,
            };
            let dot = kit::label(DOT, &["k-mark", kit::tone_class(Some(tone))]);
            dot.set_valign(gtk::Align::Center);
            row.append(&dot);
            let w = kit::label(
                &format!("{} {}", e.who(), tablet_core::text::happened(&e.what)),
                &["what", kit::tone_class(Some(tone))],
            );
            w.set_hexpand(true);
            row.append(&w);
            row.append(&kit::label(&hhmm(e.at), &["dim", "num", "k-sub"]));
            c.append(&row);
            if !e.detail.is_empty() {
                let d = wrapped(&e.detail, &["dim", "reason"]);
                d.set_margin_start(21);
                c.append(&d);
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

/// A session's bytes in and out.
fn traffic(s: &tablet_core::openvpn::Session) -> String {
    format!(
        "{} / {}",
        bytes(s.stat("BYTES_IN") as f64),
        bytes(s.stat("BYTES_OUT") as f64)
    )
}

/// What the request card shows: the requests, and the portal in their way.
fn ask_signature(s: &Snapshot) -> String {
    let asks = serde_json::to_string(&s.asks).unwrap_or_default();
    format!("{asks}{}", !s.asks.is_empty() && s.network.is_captive())
}

/// What the current tab shows, without the clock: when this is unchanged,
/// the tab is not rebuilt (tickers keep the times moving).
fn signature(s: &Snapshot, tab: Tab) -> String {
    let mut s = s.clone();
    s.now = 0.0;
    for p in &mut s.profiles {
        p.silent_for = p.silent_for.map(|q| (q / 15.0).floor());
        if let Some(sess) = &mut p.session {
            // Counters move all the time, and a ticker shows them. Checks
            // also says these, which change when something happened.
            sess.stats.retain(|k, _| {
                tab == Tab::Checks
                    && matches!(
                        k.as_str(),
                        "KEEPALIVE_TIMEOUT" | "N_RECONNECT" | "AUTH_FAILED"
                    )
            });
        }
    }
    for o in &mut s.others {
        o.stats.clear();
    }
    // Links' counters move all the time too. Checks colors the errors and the
    // drops, and tickers show the numbers.
    for l in &mut s.network.links {
        let c = std::mem::take(&mut l.counters);
        if tab == Tab::Checks {
            l.counters.rx_errors = u64::from(c.rx_errors + c.tx_errors > 0);
            l.counters.rx_dropped_per_min = u64::from(c.rx_dropped_per_min > 0);
        }
    }
    // Probe timings only need to trigger rebuilds on Checks.
    if tab != Tab::Checks {
        if let Some(lan) = &mut s.network.lan {
            lan.at = 0.0;
            lan.portal_ms = None;
            lan.dns_ms = None;
            // Now's chips and Map's LAN peers say how long each took.
            if !matches!(tab, Tab::Now | Tab::Map) {
                for pr in &mut lan.probes {
                    pr.ms = 0;
                }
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
    if !matches!(tab, Tab::Now | Tab::Wifi) {
        s.network.wifi.active_rssi = None;
        s.network.wifi.active_rate_mbps = None;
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
    fn stylesheet_has_no_hex_colors() {
        assert_eq!(
            bar_anchor::kit::has_hex_color(include_str!("style.css")),
            None,
            "style.css must use only @ba_* tokens"
        );
    }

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
    fn a_rebuild_between_two_seconds_is_not_a_second_of_traffic() {
        let mut t = Traffic::default();
        t.sample((0, 0), 100.0);
        t.sample((1_000_000, 0), 101.0);
        // render() ends in tick(): a snapshot right after the timer.
        t.sample((1_000_000, 0), 101.02);
        assert_eq!(t.latest().0, 1_000_000.0, "a rebuild drew 0 B/s");
        // Closed and open again within the 5 seconds show() lets pass.
        t.sample((5_000_000, 0), 105.0);
        assert_eq!(t.latest().0, 1_000_000.0, "4 seconds counted as one");
    }

    #[test]
    fn a_failed_ping_is_not_the_last_one() {
        let mut l = Liveness::default();
        l.heard_now(100.0);
        let seq = l.begin_ping(121.0).unwrap();
        l.finish_ping(seq, false, 126.0);
        assert!(l.lost.is_some());
        // The stream never broke and nothing changed, so no snapshot comes:
        // only another ping can find the daemon again.
        let seq = l.begin_ping(160.0).expect("asks again while offline");
        assert_eq!(
            l.finish_ping(seq, true, 160.1),
            PingOutcome::Alive { recovered: true }
        );
        // With the stream gone the snapshot is the old one, whoever answers.
        l.stream_ended(170.0);
        assert!(l.begin_ping(250.0).is_none());
        assert!(!l.answered(250.0));
        assert!(l.lost.is_some());
        l.reconnected();
        assert!(l.heard_now(251.0));
    }

    #[test]
    fn signature_follows_what_the_tab_shows() {
        use tablet_core::{checks::Probe, network::LanCheck};
        let mut a = Snapshot::default();
        a.network.lan = Some(LanCheck {
            probes: vec![Probe {
                target: "nas.example.com:445".into(),
                ok: true,
                ms: 1,
                ..Default::default()
            }],
            ..Default::default()
        });
        a.network.wifi.active_rssi = Some(-50);
        let mut b = a.clone();
        b.network.lan.as_mut().unwrap().probes[0].ms = 480;
        // Now's chips and Map's LAN peers say the milliseconds.
        for tab in [Tab::Now, Tab::Map, Tab::Checks] {
            assert_ne!(
                signature(&a, tab),
                signature(&b, tab),
                "{tab:?} stays at 1 ms"
            );
        }
        // Counters are clocks on every tab; a first error colors its row.
        let mut link = tablet_core::network::LinkView {
            name: "enp5s0".into(),
            ..Default::default()
        };
        let mut d = a.clone();
        d.network.links.push(link.clone());
        link.counters.rx_bytes = 4096;
        link.counters.rx_dropped = 7;
        let mut e = a.clone();
        e.network.links.push(link.clone());
        link.counters.rx_errors = 1;
        let mut f = a.clone();
        f.network.links.push(link);
        assert_eq!(signature(&d, Tab::Checks), signature(&e, Tab::Checks));
        assert_ne!(signature(&e, Tab::Checks), signature(&f, Tab::Checks));
        let mut c = a.clone();
        c.network.wifi.active_rssi = Some(-51);
        for tab in [Tab::Checks, Tab::Doctor, Tab::History] {
            assert_eq!(
                signature(&a, tab),
                signature(&c, tab),
                "{tab:?} rebuilt for nothing"
            );
        }
    }

    #[test]
    fn a_request_card_follows_the_portal_in_its_way() {
        use tablet_core::network::{LanCheck, PortalState};
        let mut a = Snapshot::default();
        a.asks.push(Default::default());
        a.network.lan = Some(LanCheck {
            portal: PortalState::Captive {
                portal_host: "portal.example.com".into(),
            },
            ..Default::default()
        });
        let mut b = a.clone();
        b.network.lan.as_mut().unwrap().portal = PortalState::Clear;
        assert_ne!(ask_signature(&a), ask_signature(&b));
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
            bar_anchor::look::install(
                board.drawer().window(),
                "tablet",
                include_str!("style.css"),
                None,
            );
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

            // 3b-lost. The daemon goes and comes back: typing goes on in the
            // filter, with the letters its signal has not told of yet, and
            // the passphrase outlives that and a look at another tab.
            board.wifi_pw.borrow().as_ref().unwrap().set_text("halfpass");
            let fe = board.wifi_filter_entry.borrow().clone().unwrap();
            fe.set_text("Lab-W");
            fe.set_position(-1);
            board.handle(Msg::Lost);
            pump(30);
            assert!(board.focus_in_filter(), "the letters became keys");
            let fe = board.wifi_filter_entry.borrow().clone().unwrap();
            assert_eq!((fe.text().as_str(), fe.position()), ("Lab-W", 5));
            board.handle(Msg::Up);
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));
            pump(30);
            assert!(board.is_online() && board.focus_in_filter());
            board.set_tab(Tab::Map);
            pump(30);
            board.set_tab(Tab::Wifi);
            pump(30);
            assert_eq!(board.wifi_pw.borrow().as_ref().unwrap().text(), "halfpass");
            let fe = board.wifi_filter_entry.borrow().clone().unwrap();
            assert!(fe.grab_focus());

            // 3b-post. Esc leaves the join form first, then the filter, and
            // only then would close.
            assert!(board.nested());
            board.step_back();
            pump(30);
            assert_eq!(board.wifi_selected(), None);
            assert!(board.nested(), "the filter is still on");
            board.step_back();
            pump(250);
            assert!(board.wifi_filter.borrow().is_empty());
            assert!(!board.nested());
            board
                .wifi_filter_entry
                .borrow()
                .clone()
                .unwrap()
                .set_text("Lab");
            pump(250);
            board.set_wifi_selected(Some("Lab-WPA3".into()));
            pump(30);

            // 3c. Half-typed passphrase and Auto-connect choice survive filter edit while AP remains visible.
            let fe = board.wifi_filter_entry.borrow().clone().unwrap();
            board
                .wifi_pw
                .borrow()
                .as_ref()
                .unwrap()
                .set_text("halfpass");
            board
                .wifi_auto
                .borrow()
                .as_ref()
                .unwrap()
                .set_active(false);
            fe.set_text("Lab-");
            pump(250);
            assert_eq!(
                board.wifi_pw.borrow().as_ref().unwrap().text(),
                "halfpass",
                "typed passphrase must survive filter narrowing"
            );
            assert!(
                !board.wifi_auto.borrow().as_ref().unwrap().is_active(),
                "Auto-connect choice must survive filter narrowing"
            );

            // 3c-switch (R4-1). Switching APs or opening Hidden never leaks a typed passphrase.
            fe.set_text("");
            pump(250);
            assert_eq!(
                board.wifi_pw.borrow().as_ref().unwrap().text(),
                "halfpass"
            );
            board.set_wifi_selected(Some("Home-5G".into()));
            pump(30);
            assert_eq!(
                board.wifi_pw.borrow().as_ref().unwrap().text(),
                "",
                "switching AP selection must never carry over previous AP passphrase"
            );
            assert!(
                board.wifi_pw_draft.borrow().is_none(),
                "wifi_pw_draft must stay empty after switching AP selection"
            );
            board
                .wifi_pw
                .borrow()
                .as_ref()
                .unwrap()
                .set_text("secret2");
            board.toggle_hidden_wifi();
            pump(30);
            assert!(board.wifi_hidden_open());
            assert!(
                board.wifi_pw.borrow().is_none(),
                "opening hidden form must drop AP password entry"
            );
            assert!(
                board.wifi_pw_draft.borrow().is_none(),
                "opening hidden form must not re-stash AP passphrase"
            );
            board.toggle_hidden_wifi();
            pump(30);
            // Restore Lab-WPA3 selected with "halfpass" for the 3c-post radio sync check.
            board.set_wifi_selected(Some("Lab-WPA3".into()));
            pump(30);
            board
                .wifi_pw
                .borrow()
                .as_ref()
                .unwrap()
                .set_text("halfpass");

            // 3c-post (R3-1). Radio switch still syncs from snapshots while AP form is open.
            let mut off_snap = make_snap(both.clone(), true);
            off_snap.network.wifi.powered = false;
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(off_snap),
            }));
            pump(30);
            let sw = board.wifi_radio.borrow().as_ref().unwrap().switch().clone();
            assert!(
                !sw.state() && !sw.is_active(),
                "radio switch must sync powered=false while AP form is open"
            );
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));
            pump(30);
            assert!(sw.state() && sw.is_active());

            // 3c-twin. Connected to one network, typing the passphrase of another with its
            // name: a scan does not take the form away, or the letters typed next are keys.
            let twins = vec![
                net("Lab-WPA3", WifiSecurity::Open, true),
                net("Lab-WPA3", WifiSecurity::Wpa3, false),
            ];
            board.set_wifi_selected(None);
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(twins.clone(), true)),
            }));
            board.select_wifi(&twins[1]);
            pump(30);
            let pw = board.wifi_pw.borrow().clone().unwrap();
            pw.set_text("halfpass");
            let mut moved = twins.clone();
            moved[1].rssi_dbm -= 9;
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(moved, true)),
            }));
            pump(30);
            assert_eq!(board.wifi_selected().as_deref(), Some("Lab-WPA3"));
            assert_eq!(board.wifi_pw.borrow().as_ref().unwrap().text(), "halfpass");
            let focus = gtk::prelude::GtkWindowExt::focus(board.drawer().window());
            assert!(focus.is_some_and(|w| w.is_ancestor(&pw)));

            // 3c-ii. Activating pw_in while offline keeps passphrase and form intact.
            board.handle(Msg::Lost);
            pump(30);
            board
                .wifi_pw
                .borrow()
                .as_ref()
                .unwrap()
                .emit_by_name::<()>("activate", &[]);
            pump(30);
            assert_eq!(board.wifi_selected().as_deref(), Some("Lab-WPA3"));
            assert_eq!(board.wifi_pw.borrow().as_ref().unwrap().text(), "halfpass");
            board.handle(Msg::Up);
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));
            pump(30);

            // 3d. Hidden form stays open while scan list updates in place.
            board.set_wifi_filter_raw(String::new());
            board.set_wifi_selected(None);
            pump(30);
            board.toggle_hidden_wifi();
            pump(30);
            assert!(board.wifi_hidden_open());
            let mut three = both.clone();
            three.push(net("Fresh-AP", WifiSecurity::Open, false));
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(three, true)),
            }));
            pump(50);
            assert!(board.wifi_hidden_open());
            assert!(
                named(&board.content, "wifi:join:Fresh-AP").is_some(),
                "new scan result must appear while hidden form is open"
            );

            // 3e. Backend going to "none" clears hidden/selected state.
            let mut no_backend = make_snap(vec![], false);
            no_backend.network.wifi.backend = "none".into();
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(no_backend),
            }));
            board.built.borrow_mut().clear();
            board.render();
            pump(30);
            assert!(!board.wifi_hidden_open());
            assert_eq!(board.wifi_selected(), None);

            // 4. Rule 10 fit check: 32-char SSID + all badges must fit <= configured width (400px default).
            let mut fit_snap = make_snap(
                vec![WifiNetwork {
                    id: "long".into(),
                    ssid: "Corporate-Guest-Conference-WiFi1".into(),
                    band: "6 GHz".into(),
                    rssi_dbm: -71,
                    security: WifiSecurity::Enterprise,
                    connected: false,
                    saved: true,
                    portal: true,
                    auto_connect: true,
                    ..Default::default()
                }],
                false,
            );
            fit_snap.network.online = true;
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(fit_snap),
            }));
            board.set_wifi_filter_raw(String::new());
            board.built.borrow_mut().clear();
            board.render();
            pump(60);
            let (min_w, _, _, _) = board.panel.measure(gtk::Orientation::Horizontal, -1);
            let cap = (board.cfg.borrow().drawer.width as i32).max(400);
            assert!(
                min_w <= cap,
                "panel min width {min_w}px exceeded cap {cap}px with 32-char SSID + badges"
            );

            // 5. Checks `why` input keeps focus while cards above it update live.
            board.set_tab(Tab::Checks);
            pump(40);
            let why_in = named(&board.content, "checks:why:input").expect("why entry");
            assert!(why_in.grab_focus());
            let mut fail_snap = make_snap(both.clone(), false);
            fail_snap.network.lan = Some(tablet_core::network::LanCheck {
                probes: vec![tablet_core::checks::Probe {
                    target: "api.example:443".into(),
                    ok: false,
                    error: Some("no address (the name did not resolve)".into()),
                    ..Default::default()
                }],
                ..Default::default()
            });
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(fail_snap),
            }));
            pump(40);
            assert!(
                board.focus_in_why(),
                "checks:why:input must keep focus across snapshot refresh"
            );
            fn has_label_text(root: &gtk::Widget, needle: &str) -> bool {
                if let Some(l) = root.downcast_ref::<gtk::Label>()
                    && l.text().contains(needle)
                {
                    return true;
                }
                let mut c = root.first_child();
                while let Some(ch) = c {
                    if has_label_text(&ch, needle) {
                        return true;
                    }
                    c = ch.next_sibling();
                }
                false
            }
            assert!(
                has_label_text(board.content.upcast_ref(), "NEEDS ATTENTION"),
                "Checks cards above `why` must refresh live even while why input has focus"
            );
            board.handle(Msg::Lost);
            pump(40);
            assert!(board.focus_in_why(), "the letters became keys");
            board.handle(Msg::Up);
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both.clone(), true)),
            }));

            // 5b. Tab out of a field: the digits of what is typed on go to
            // tabs, and the Enter after them is not the primary action's.
            let press = |key, in_entry| {
                board.key(Press {
                    key,
                    code: 0,
                    mods: gdk::ModifierType::empty(),
                    fresh: true,
                    in_entry,
                })
            };
            press(gdk::Key::Tab, true);
            press(gdk::Key::_1, false);
            assert!(board.tab.get() == Tab::Now && board.unfocused.get() && board.left_field.get());
            {
                let hints = board.last_hints.borrow();
                assert!(
                    hints
                        .iter()
                        .all(|(k, _)| !matches!(*k, "Enter" | "n" | "r" | "k" | "w" | "/")),
                    "hints should omit disarmed keys: {hints:?}"
                );
            }
            press(gdk::Key::w, false);
            assert!(
                board.tab.get() == Tab::Now,
                "w must not switch tabs while left_field is set"
            );
            press(gdk::Key::_2, false);
            assert!(board.tab.get() == Tab::Wifi && board.left_field.get());
            assert!(
                board.last_hints.borrow().iter().all(|(k, _)| *k != "/"),
                "hints should omit / while left_field is set: {:?}",
                board.last_hints.borrow()
            );
            press(gdk::Key::slash, false);
            assert!(
                !board.focus_in_filter(),
                "/ must not focus filter while left_field is set"
            );
            press(gdk::Key::_1, false);
            press(gdk::Key::Down, false);
            assert!(!board.unfocused.get() && !board.left_field.get());
            assert!(
                board.last_hints.borrow().iter().any(|(k, _)| *k == "Enter"),
                "hints should restore Enter after arrow: {:?}",
                board.last_hints.borrow()
            );
            // Esc out of `why` input updates footer from Esc back to Esc close and hides Enter.
            board.set_tab(Tab::Checks);
            pump(30);
            let why_in = named(&board.content, "checks:why:input").expect("why entry");
            assert!(why_in.grab_focus());
            pump(20);
            assert!(
                board.last_hints.borrow().contains(&("Esc", "back")),
                "why focus should show Esc back: {:?}",
                board.last_hints.borrow()
            );
            press(gdk::Key::Escape, true);
            assert!(
                board.last_hints.borrow().contains(&("Esc", "close"))
                    && board.last_hints.borrow().iter().all(|(k, _)| *k != "Enter"),
                "Esc out of why should show Esc close without Enter: {:?}",
                board.last_hints.borrow()
            );
            // Out of a form's menu too, but not off a button in the list.
            board.set_tab(Tab::Wifi);
            board.toggle_hidden_wifi();
            pump(30);
            let form = board.wifi_hidden_form().unwrap().0;
            assert!(form.child_focus(gtk::DirectionType::TabForward));
            press(gdk::Key::Tab, false);
            press(gdk::Key::_1, false);
            assert!(board.tab.get() == Tab::Now && board.unfocused.get());
            board.set_tab(Tab::Wifi);
            press(gdk::Key::Escape, false);
            assert!(!board.wifi_hidden_open());
            let join = named(&board.content, "wifi:join:Lab-WPA3").unwrap();
            assert!(join.grab_focus());
            press(gdk::Key::_1, false);
            assert!(!board.unfocused.get());

            // 6. All 6 tabs satisfy Rule 10 (<= 400px) and Rule 8 (>= 10.4px font floor)
            // even with long polkit DNS error, unresolved probe, 32-char SSID, and 2 tunnels.
            let mut stress = make_snap(
                vec![WifiNetwork {
                    id: "long".into(),
                    ssid: "Corporate-Guest-Conference-WiFi1".into(),
                    band: "6 GHz".into(),
                    rssi_dbm: -71,
                    security: WifiSecurity::Enterprise,
                    connected: false,
                    saved: true,
                    portal: true,
                    auto_connect: true,
                    ..Default::default()
                }],
                true,
            );
            stress.now = 1_767_024_000.0;
            stress.network.online = true;
            stress.network.default_device = Some("eth0".into());
            stress.network.default_gateway = Some("192.0.2.1".into());
            stress.network.links = vec![
                tablet_core::network::LinkView {
                    name: "eth0".into(),
                    kind: tablet_core::network::LinkKind::Ethernet,
                    carrier: true,
                    default_route: true,
                    addrs: vec!["192.0.2.10/24".into()],
                    speed_mbps: Some(2500),
                    mtu: 1500,
                    ..Default::default()
                },
                tablet_core::network::LinkView {
                    name: "tun0".into(),
                    kind: tablet_core::network::LinkKind::Vpn,
                    carrier: true,
                    addrs: vec!["10.8.0.2/24".into()],
                    mtu: 1500,
                    ..Default::default()
                },
                tablet_core::network::LinkView {
                    name: "wg0".into(),
                    kind: tablet_core::network::LinkKind::WireGuard,
                    carrier: true,
                    addrs: vec!["10.9.0.2/24".into()],
                    mtu: 1420,
                    ..Default::default()
                },
            ];
            stress.network.lan = Some(tablet_core::network::LanCheck {
                probes: vec![tablet_core::checks::Probe {
                    target: "192.0.2.1:53".into(),
                    ok: true,
                    ms: 1,
                    ..Default::default()
                }],
                dns_ok: Some(true),
                dns_ms: Some(1),
                portal_ms: Some(25),
                ..Default::default()
            });
            stress.profiles = vec![ProfileView {
                name: "work".into(),
                phase: Phase::Held,
                health: tablet_core::checks::Health::Failing,
                session: Some(tablet_core::openvpn::Session {
                    device: "tun0".into(),
                    ..Default::default()
                }),
                checks: Some(tablet_core::checks::Report {
                    device: "tun0".into(),
                    probes: vec![tablet_core::checks::Probe {
                        target: "api.corp.example:443".into(),
                        ok: false,
                        error: Some("no address (the name did not resolve)".into()),
                        ..Default::default()
                    }],
                    dns_error: Some(
                        "Not authorized to manipulate DNS settings on tun0: polkit rule org.freedesktop.resolve1.set-dns-servers denied by policy (install /etc/polkit-1/rules.d/50-tablet.rules)".into(),
                    ),
                    ..Default::default()
                }),
                ..Default::default()
            }];
            stress.history = vec![
                tablet_core::model::Entry {
                    at: stress.now - 300.0,
                    profile: "work".into(),
                    what: "recovered".into(),
                    detail: "probes healthy again".into(),
                },
                tablet_core::model::Entry {
                    at: stress.now - 86_400.0,
                    profile: "work".into(),
                    what: "dropped".into(),
                    detail: "keepalive timeout".into(),
                },
            ];
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(stress.clone()),
            }));

            let base_w = board.cfg.borrow().drawer.width;
            let display = gtk::gdk::Display::default().expect("display");
            for (scale_name, scale) in [
                ("default", bar_anchor::config::Scale::Default),
                ("large", bar_anchor::config::Scale::Large),
            ] {
                let bcfg = bar_anchor::config::Config {
                    scale,
                    ..bar_anchor::config::Config::default()
                };
                let prov = gtk::CssProvider::new();
                let is_large = matches!(scale, bar_anchor::config::Scale::Large);
                let audit_board = if is_large {
                    prov.load_from_string(&bar_anchor::look::base_css_for(&bcfg));
                    gtk::style_context_add_provider_for_display(
                        &display,
                        &prov,
                        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION + 5,
                    );
                    let ab = Board::new(app, tx.clone(), true);
                    ab.drawer().window().add_css_class("drawer");
                    ab.drawer().window().add_css_class("tablet");
                    ab.drawer().window().add_css_class("scale-large");
                    ab.drawer().window().present();
                    ab.handle(Msg::Event(Event::Snapshot {
                        snapshot: Box::new(stress.clone()),
                    }));
                    ab.drawer().open(None, |_| {});
                    ab
                } else {
                    board.clone()
                };
                let cap = bcfg.effective_width(base_w).round() as i32;
                let floor = bar_anchor::kit::DEFAULT_FONT_FLOOR_PX * scale.factor();
                for tab in Tab::ALL {
                    audit_board.set_tab(tab);
                    audit_board.built.borrow_mut().clear();
                    audit_board.render();
                    pump(50);
                    let ctx = format!("{scale_name}/{tab:?}");
                    bar_anchor::kit::assert_width_fit(&audit_board.panel, cap, &ctx);
                    bar_anchor::kit::assert_font_floor(&audit_board.panel, floor, &ctx);
                }
                if is_large {
                    audit_board.drawer().window().destroy();
                    gtk::style_context_remove_provider_for_display(&display, &prov);
                }
            }

            // 7. S1 + S2: radio switch requires settle + press-again for off,
            // and Enter on focused Switch is handled by the Switch (never primary).
            board.set_tab(Tab::Wifi);
            board.built.borrow_mut().clear();
            board.render();
            pump(40);
            let radio = named(&board.content, "wifi:radio")
                .expect("wifi:radio switch")
                .downcast::<gtk::Switch>()
                .expect("wifi:radio is Switch");
            assert!(radio.grab_focus());
            assert!(
                bar_anchor::keys::activatable_focused(board.drawer().window()),
                "focused Switch must block drawer primary Enter"
            );
            assert!(
                !board.toggle_wifi_radio(false),
                "first/unsettled toggle off must not succeed immediately"
            );
            assert!(radio.state(), "radio switch must remain on until snapshot");

            // Full rebuild with non-empty saved filter keeps focus on a named join button.
            board.set_tab(Tab::Wifi);
            board.set_wifi_filter_raw("Lab".into());
            board.handle(Msg::Event(Event::Snapshot {
                snapshot: Box::new(make_snap(both, false)),
            }));
            board.built.borrow_mut().clear();
            board.render();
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
