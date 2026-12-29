//! Reusable Lamproom drawer kit prototype (`k-*` classes over `@ba_*` tokens
//! and `bar_anchor::look::Ink`).
//!
//! Zero app-domain imports live here: every widget is designed for direct
//! graduation into `bar-anchor` so all 17 Gantry lamps share one coherent
//! design language across all 8 Depot palettes (6 dark + 2 light).

use bar_anchor::look::Ink;
use bar_anchor::widgets;
use gtk::glib;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

mod wrap_imp {
    use super::*;

    #[derive(Default)]
    pub struct WrapLayout {
        pub col_gap: Cell<i32>,
        pub row_gap: Cell<i32>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for WrapLayout {
        const NAME: &'static str = "TabletWrapLayout";
        type Type = super::WrapLayout;
        type ParentType = gtk::LayoutManager;
    }

    impl ObjectImpl for WrapLayout {}

    impl LayoutManagerImpl for WrapLayout {
        fn request_mode(&self, _widget: &gtk::Widget) -> gtk::SizeRequestMode {
            gtk::SizeRequestMode::HeightForWidth
        }

        fn measure(
            &self,
            widget: &gtk::Widget,
            orientation: gtk::Orientation,
            for_size: i32,
        ) -> (i32, i32, i32, i32) {
            let col_gap = self.col_gap.get();
            let row_gap = self.row_gap.get();
            let mut max_child_w = 0;
            let mut sum_w = 0;
            let mut items = vec![];
            let mut child = widget.first_child();
            while let Some(c) = child {
                if c.should_layout() {
                    let (min_w, nat_w, _, _) = c.measure(gtk::Orientation::Horizontal, -1);
                    let w = nat_w.max(min_w);
                    max_child_w = max_child_w.max(min_w);
                    sum_w += w;
                    items.push((c.clone(), min_w, w));
                }
                child = c.next_sibling();
            }
            if items.is_empty() {
                return (0, 0, -1, -1);
            }
            let nat_total_w = sum_w + col_gap * (items.len() as i32 - 1);
            if orientation == gtk::Orientation::Horizontal {
                return (max_child_w, nat_total_w, -1, -1);
            }
            let avail = if for_size < 0 { nat_total_w } else { for_size };
            let mut x = 0;
            let mut line_h = 0;
            let mut total_h = 0;
            for (i, (c, min_w, w)) in items.into_iter().enumerate() {
                let h_for = if for_size > 0 && w > for_size {
                    for_size.max(min_w)
                } else {
                    -1
                };
                let (min_h, nat_h, _, _) = c.measure(gtk::Orientation::Vertical, h_for);
                let h = nat_h.max(min_h);
                let cw = w.min(avail.max(min_w));
                if i > 0 && x + col_gap + cw > avail {
                    total_h += line_h + row_gap;
                    x = cw;
                    line_h = h;
                } else {
                    if i > 0 {
                        x += col_gap;
                    }
                    x += cw;
                    line_h = line_h.max(h);
                }
            }
            total_h += line_h;
            (total_h, total_h, -1, -1)
        }

        fn allocate(&self, widget: &gtk::Widget, width: i32, _height: i32, _baseline: i32) {
            let col_gap = self.col_gap.get();
            let row_gap = self.row_gap.get();
            let avail = width.max(1);
            let mut items = vec![];
            let mut child = widget.first_child();
            while let Some(c) = child {
                if c.should_layout() {
                    let (min_w, nat_w, _, _) = c.measure(gtk::Orientation::Horizontal, -1);
                    let cw = nat_w.max(min_w).min(avail.max(min_w));
                    let (min_h, nat_h, _, _) = c.measure(gtk::Orientation::Vertical, cw);
                    items.push((c.clone(), cw, nat_h.max(min_h)));
                }
                child = c.next_sibling();
            }
            type WrapItem = (gtk::Widget, i32, i32);
            let mut rows: Vec<(i32, Vec<WrapItem>)> = vec![];
            let mut x = 0;
            let mut row_h = 0;
            let mut cur: Vec<WrapItem> = vec![];
            for (c, cw, ch) in items {
                if !cur.is_empty() && x + col_gap + cw > avail {
                    rows.push((row_h, cur));
                    cur = vec![(c, cw, ch)];
                    x = cw;
                    row_h = ch;
                } else {
                    if !cur.is_empty() {
                        x += col_gap;
                    }
                    x += cw;
                    row_h = row_h.max(ch);
                    cur.push((c, cw, ch));
                }
            }
            if !cur.is_empty() {
                rows.push((row_h, cur));
            }
            let mut y = 0;
            for (rh, row) in rows {
                let mut rx = 0;
                for (c, cw, ch) in row {
                    let cy = y + (rh - ch) / 2;
                    let alloc = gtk::Allocation::new(rx, cy, cw, ch);
                    c.size_allocate(&alloc, -1);
                    rx += cw + col_gap;
                }
                y += rh + row_gap;
            }
        }
    }

    #[derive(Default)]
    pub struct WrapBox;

    #[glib::object_subclass]
    impl ObjectSubclass for WrapBox {
        const NAME: &'static str = "TabletWrapBox";
        type Type = super::WrapBox;
        type ParentType = gtk::Widget;
    }

    impl ObjectImpl for WrapBox {
        fn dispose(&self) {
            while let Some(c) = self.obj().first_child() {
                c.unparent();
            }
        }
    }

    impl WidgetImpl for WrapBox {}
}

glib::wrapper! {
    pub struct WrapLayout(ObjectSubclass<wrap_imp::WrapLayout>)
        @extends gtk::LayoutManager;
}

impl WrapLayout {
    pub fn new(col_gap: i32, row_gap: i32) -> Self {
        let obj: Self = glib::Object::new();
        obj.imp().col_gap.set(col_gap);
        obj.imp().row_gap.set(row_gap);
        obj
    }
}

glib::wrapper! {
    /// Tight flow-wrapping container that packs items left-to-right at their
    /// natural widths without `FlowBox` column alignment gaps.
    pub struct WrapBox(ObjectSubclass<wrap_imp::WrapBox>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl WrapBox {
    pub fn new(col_gap: i32, row_gap: i32) -> Self {
        let obj: Self = glib::Object::new();
        obj.set_layout_manager(Some(WrapLayout::new(col_gap, row_gap)));
        obj
    }

    pub fn append(&self, child: &impl IsA<gtk::Widget>) {
        child.set_parent(self);
    }
}

/// Semantic tone covering all Lamproom signal roles, including `Burn` (missing
/// from `bar_anchor::widgets::Status` v0.8) and safe `Idle` separation
/// (`ink.idle` for marks, `@ba_dim` for text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tone {
    Go,
    Caution,
    Burn,
    Stop,
    Frost,
    #[allow(dead_code)]
    Violet,
    #[default]
    Idle,
    Plain,
}

impl Tone {
    pub fn class(self) -> &'static str {
        match self {
            Tone::Go => "k-go",
            Tone::Caution => "k-caution",
            Tone::Burn => "k-burn",
            Tone::Stop => "k-stop",
            Tone::Frost => "k-frost",
            Tone::Violet => "k-violet",
            Tone::Idle => "k-idle",
            Tone::Plain => "k-plain",
        }
    }

    /// Stroke/mark color from live CSS `Ink`.
    pub fn mark_ink(self, ink: &Ink) -> (f64, f64, f64) {
        match self {
            Tone::Go => ink.go,
            Tone::Caution => ink.caution,
            Tone::Burn => ink.burn,
            Tone::Stop => ink.stop,
            Tone::Frost => ink.frost,
            Tone::Violet => ink.violet,
            Tone::Idle => ink.idle,
            Tone::Plain => ink.fg,
        }
    }
}

/// Visual emphasis level for cards, preventing healthy secondary cards from
/// competing with hero or trouble cards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Emphasis {
    /// Quiet card on `@ba_tile` with neutral subtle border.
    Quiet,
    /// Highlighted card with a meaningful (>= 0.70 alpha) semantic border.
    Outline,
    /// Trouble or attention card with semantic border plus subtle (<= 0.08) tint.
    Tint,
    /// Active inline form or selected item (`@ba_accent` border + 0.08 tint).
    Selected,
}

/// A left-aligned label that ellipsizes by default so long strings never widen
/// the drawer past its configured width.
pub fn label(text: &str, classes: &[&str]) -> gtk::Label {
    let l = widgets::label(text, classes);
    l.set_ellipsize(gtk::pango::EllipsizeMode::End);
    l
}

/// A label with an explicit ellipsize mode and full-text tooltip.
pub fn ellipsized(text: &str, classes: &[&str], mode: gtk::pango::EllipsizeMode) -> gtk::Label {
    let l = widgets::label(text, classes);
    l.set_ellipsize(mode);
    l.set_tooltip_text(Some(text));
    l
}

/// Wrapped text with no forced line cap.
pub fn wrapped(text: &str, classes: &[&str]) -> gtk::Label {
    widgets::wrapped(text, classes, None)
}

/// A structured card container using `k-card` + optional tone + emphasis.
pub fn card(tone: Option<Tone>, emphasis: Emphasis) -> gtk::Box {
    let b = gtk::Box::new(gtk::Orientation::Vertical, 6);
    b.add_css_class("k-card");
    match emphasis {
        Emphasis::Quiet => b.add_css_class("k-quiet"),
        Emphasis::Outline => b.add_css_class("k-outline"),
        Emphasis::Tint => b.add_css_class("k-tint"),
        Emphasis::Selected => b.add_css_class("k-selected"),
    }
    if let Some(t) = tone {
        b.add_css_class(t.class());
    }
    b
}

/// Card section heading: ellipsized kicker left (never widens the panel),
/// arbitrary widget (pill badge, live ticker, etc.) on the right.
pub fn heading(left: &str, right: Option<&gtk::Widget>, tone: Option<Tone>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    row.add_css_class("k-head");
    let mut cls = vec!["k-label"];
    if let Some(t) = tone {
        cls.push(t.class());
    }
    let l = ellipsized(left, &cls, gtk::pango::EllipsizeMode::End);
    l.set_hexpand(true);
    l.set_valign(gtk::Align::Center);
    row.append(&l);
    if let Some(r) = right {
        r.set_hexpand(false);
        r.set_halign(gtk::Align::End);
        r.set_valign(gtk::Align::Center);
        row.append(r);
    }
    row
}

/// Compact pill badge with semantic border and subtle fill (<= 0.06 tint).
pub fn badge(text: &str, tone: Tone) -> gtk::Label {
    let l = widgets::label(text, &["k-badge", tone.class()]);
    l.set_xalign(0.5);
    l.set_valign(gtk::Align::Center);
    l.set_ellipsize(gtk::pango::EllipsizeMode::None);
    l
}

/// Tight wrapping strip of badges or compact chips that never forces
/// horizontal growth or aligns items into ragged `FlowBox` columns.
pub fn badge_row(items: impl IntoIterator<Item = gtk::Widget>) -> WrapBox {
    let wb = WrapBox::new(5, 4);
    wb.add_css_class("k-badge-row");
    wb.set_halign(gtk::Align::Start);
    for w in items {
        w.set_halign(gtk::Align::Start);
        wb.append(&w);
    }
    wb
}

/// Subtle uppercase group divider inside a card (e.g., `VPN`, `LAN / HOMELAB`).
pub fn section_kicker(text: &str) -> gtk::Label {
    let l = label(text, &["k-kicker"]);
    l.set_margin_top(4);
    l
}

/// Status mark for diagnostic/check rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Ok,
    Warn,
    Fail,
    Note,
}

impl Mark {
    fn glyph(self) -> &'static str {
        match self {
            Mark::Ok => "\u{2713}",
            Mark::Warn => "!",
            Mark::Fail => "\u{2717}",
            Mark::Note => "\u{25cf}",
        }
    }

    fn tone(self) -> Tone {
        match self {
            Mark::Ok => Tone::Go,
            Mark::Warn => Tone::Caution,
            Mark::Fail => Tone::Stop,
            Mark::Note => Tone::Idle,
        }
    }

    fn spoken(self) -> &'static str {
        match self {
            Mark::Ok => "ok",
            Mark::Warn => "warning",
            Mark::Fail => "failed",
            Mark::Note => "note",
        }
    }
}

/// Unified check/diagnostic row: colored mark glyph with accessible name,
/// ellipsized primary text with tooltip, and right-aligned tabular metric.
pub fn mark_row(mark: Mark, text: &str, right: &str, right_tone: Option<Tone>) -> gtk::Box {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 7);
    row.add_css_class("k-mark-row");
    let m = widgets::label(mark.glyph(), &["k-mark", mark.tone().class()]);
    m.set_xalign(0.5);
    m.set_valign(gtk::Align::Center);
    m.update_property(&[gtk::accessible::Property::Label(mark.spoken())]);
    row.append(&m);

    let t = ellipsized(text, &["k-mark-text"], gtk::pango::EllipsizeMode::Middle);
    t.set_hexpand(true);
    t.set_valign(gtk::Align::Center);
    row.append(&t);

    if !right.is_empty() {
        let mut cls = vec!["k-mark-val", "num"];
        if let Some(rt) = right_tone {
            cls.push(rt.class());
        } else {
            cls.push("dim");
        }
        let r = ellipsized(right, &cls, gtk::pango::EllipsizeMode::End);
        r.set_max_width_chars(18);
        r.set_xalign(1.0);
        r.set_valign(gtk::Align::Center);
        row.append(&r);
    }
    row
}

/// Diagnostic row with an optional indented wrapped detail line underneath, so
/// long errors (e.g. polkit refusals or DNS messages) never widen the panel.
pub fn mark_row_detail(
    mark: Mark,
    text: &str,
    right: &str,
    right_tone: Option<Tone>,
    detail: Option<&str>,
) -> gtk::Box {
    let Some(detail) = detail.filter(|d| !d.is_empty()) else {
        return mark_row(mark, text, right, right_tone);
    };
    let outer = gtk::Box::new(gtk::Orientation::Vertical, 2);
    outer.append(&mark_row(mark, text, right, right_tone));
    let cls = match right_tone.unwrap_or_else(|| mark.tone()) {
        Tone::Idle | Tone::Plain => vec!["reason", "mono", "dim"],
        t => vec!["reason", "mono", t.class()],
    };
    let dl = wrapped(detail, &cls);
    dl.set_margin_start(21);
    outer.append(&dl);
    outer
}

/// Key/value grid: crisp two-column metadata with tabular right-aligned values.
pub fn kv(rows: &[(&str, String, Option<Tone>)]) -> gtk::Grid {
    let grid = gtk::Grid::new();
    grid.add_css_class("k-kv");
    grid.set_row_spacing(4);
    grid.set_column_spacing(10);
    for (i, (k, v, tone)) in rows.iter().enumerate() {
        let kl = label(k, &["k-kv-k"]);
        kl.set_xalign(0.0);
        kl.set_valign(gtk::Align::Center);
        grid.attach(&kl, 0, i as i32, 1, 1);

        let mut cls = vec!["k-kv-v", "num"];
        if let Some(t) = tone {
            cls.push(t.class());
        }
        let vl = ellipsized(v, &cls, gtk::pango::EllipsizeMode::End);
        vl.set_xalign(1.0);
        vl.set_hexpand(true);
        vl.set_valign(gtk::Align::Center);
        grid.attach(&vl, 1, i as i32, 1, 1);
    }
    grid
}

/// Two-line structured list row (`k-row`):
/// - Line 1: optional lead glyph, ellipsized bold title, tabular value, and
///   size-grouped primary action button.
/// - Line 2: wrapping badge strip + optional secondary action on the right.
#[allow(clippy::too_many_arguments)]
pub fn list_row(
    lead: Option<&gtk::Widget>,
    title: &str,
    right_top: &str,
    badges: Vec<gtk::Widget>,
    action_top: Option<&gtk::Widget>,
    action_bottom: Option<&gtk::Widget>,
    tone: Option<Tone>,
    action_group: Option<&gtk::SizeGroup>,
) -> gtk::Box {
    let outer = gtk::Box::new(gtk::Orientation::Vertical, 5);
    outer.add_css_class("k-row");
    if let Some(t) = tone {
        outer.add_css_class(t.class());
    }

    let top = gtk::Box::new(gtk::Orientation::Horizontal, 7);
    if let Some(l) = lead {
        l.set_valign(gtk::Align::Center);
        top.append(l);
    }
    let name = ellipsized(title, &["k-row-title"], gtk::pango::EllipsizeMode::End);
    name.set_hexpand(true);
    name.set_valign(gtk::Align::Center);
    top.append(&name);

    if !right_top.is_empty() {
        let val = widgets::label(right_top, &["k-row-val", "dim", "num"]);
        val.set_xalign(1.0);
        val.set_valign(gtk::Align::Center);
        top.append(&val);
    }
    if let Some(act) = action_top {
        act.set_valign(gtk::Align::Center);
        if let Some(g) = action_group {
            g.add_widget(act);
        }
        top.append(act);
    }
    outer.append(&top);

    if !badges.is_empty() || action_bottom.is_some() {
        let bot = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let br = badge_row(badges);
        br.set_hexpand(true);
        br.set_valign(gtk::Align::Center);
        bot.append(&br);
        if let Some(act) = action_bottom {
            act.set_valign(gtk::Align::Center);
            bot.append(act);
        }
        outer.append(&bot);
    }
    outer
}

/// Real labeled GTK switch control (`k-switch-row`) with programmatic-update
/// guard and confirmation-only state: `on_toggle` returns whether the request
/// was accepted, and the switch stays at its confirmed `state` until a daemon
/// snapshot updates it.
pub fn switch_row(
    name: &str,
    title: &str,
    subtitle: Option<&str>,
    active: bool,
    sensitive: bool,
    on_toggle: impl Fn(bool) -> bool + 'static,
) -> (gtk::Box, gtk::Switch, Rc<Cell<bool>>) {
    let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    row.add_css_class("k-switch-row");

    let text_col = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    text_col.set_hexpand(true);
    text_col.set_valign(gtk::Align::Center);
    let t = ellipsized(title, &["bright", "mono"], gtk::pango::EllipsizeMode::End);
    text_col.append(&t);
    if let Some(sub) = subtitle {
        let s = ellipsized(sub, &["dim", "k-sub"], gtk::pango::EllipsizeMode::End);
        text_col.append(&s);
    }
    row.append(&text_col);

    let sw = gtk::Switch::new();
    sw.set_widget_name(name);
    sw.set_focus_on_click(false);
    sw.set_valign(gtk::Align::Center);
    sw.set_active(active);
    sw.set_state(active);
    sw.set_sensitive(sensitive);
    sw.update_property(&[gtk::accessible::Property::Label(title)]);
    let updating = Rc::new(Cell::new(false));
    let upd = updating.clone();
    sw.connect_state_set(move |sw, want| {
        if upd.get() {
            return gtk::glib::Propagation::Proceed;
        }
        let _accepted = on_toggle(want);
        upd.set(true);
        sw.set_active(sw.state());
        upd.set(false);
        gtk::glib::Propagation::Stop
    });
    row.append(&sw);
    (row, sw, updating)
}

/// Crisp 3-arc Cairo Wi-Fi signal-strength glyph colored from `Ink::of(area)`.
pub fn wifi_signal(rssi_dbm: i32, tone: Tone, portal: bool) -> gtk::DrawingArea {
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
        // Center dot.
        let (dot_col, dot_alpha) = if bars > 0 || portal {
            (lit, 0.98)
        } else {
            (dim, 0.65)
        };
        cr.set_source_rgba(dot_col.0, dot_col.1, dot_col.2, dot_alpha);
        cr.arc(cx, cy, 1.35, 0.0, std::f64::consts::TAU);
        let _ = cr.fill();

        // Tiny portal attention pip in top-right corner when intercepted.
        if portal {
            cr.set_source_rgba(ink.burn.0, ink.burn.1, ink.burn.2, 0.98);
            cr.arc(w as f64 - 2.6, 2.8, 2.1, 0.0, std::f64::consts::TAU);
            let _ = cr.fill();
        }
    });
    area
}

/// Scrolled body wrapped in an `Overlay` with a subtle bottom scroll cue that
/// appears only while more content sits below the viewport.
pub fn scroll_body(content: &gtk::Box) -> (gtk::Overlay, gtk::ScrolledWindow) {
    let scroll = gtk::ScrolledWindow::new();
    scroll.set_hscrollbar_policy(gtk::PolicyType::Never);
    scroll.set_propagate_natural_height(true);
    scroll.set_child(Some(content));

    let overlay = gtk::Overlay::new();
    overlay.set_child(Some(&scroll));

    let cue = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    cue.add_css_class("k-scroll-cue");
    cue.set_halign(gtk::Align::Fill);
    cue.set_valign(gtk::Align::End);
    cue.set_can_target(false);
    let pill = widgets::label("\u{2193} more", &["k-scroll-pill"]);
    pill.set_hexpand(true);
    pill.set_halign(gtk::Align::Center);
    cue.append(&pill);
    cue.set_visible(false);
    overlay.add_overlay(&cue);

    let update = {
        let cue = cue.clone();
        let adj = scroll.vadjustment();
        move || {
            let max = adj.upper() - adj.page_size();
            let more = max > 4.0 && adj.value() < max - 2.0;
            cue.set_visible(more);
        }
    };
    let adj = scroll.vadjustment();
    let u1 = update.clone();
    adj.connect_value_changed(move |_| u1());
    let u2 = update.clone();
    adj.connect_changed(move |_| u2());
    let u3 = update;
    adj.connect_notify_local(Some("page-size"), move |_, _| u3());

    (overlay, scroll)
}

/// Wrapping footer key-cap strip using `.footer .key` badges so hints stay
/// readable at 400px without ever clipping into an undifferentiated sentence.
pub fn footer_hints(hints: &[(&str, &str)]) -> WrapBox {
    let wb = WrapBox::new(8, 4);
    wb.add_css_class("k-footer-hints");
    for (k, what) in hints {
        let pair = gtk::Box::new(gtk::Orientation::Horizontal, 4);
        let key = widgets::label(k, &["key"]);
        key.set_valign(gtk::Align::Center);
        let txt = widgets::label(what, &["k-hint-text"]);
        txt.set_valign(gtk::Align::Center);
        pair.append(&key);
        pair.append(&txt);
        wb.append(&pair);
    }
    wb
}

/// One directed spline connecting two real GTK4 widgets inside [`flow_canvas`].
pub struct FlowEdge {
    pub from: gtk::Widget,
    pub to: gtk::Widget,
    pub from_y_frac: f64,
    pub tone: Tone,
    pub dashed: bool,
    pub arrow: bool,
}

/// Hybrid flow diagram: real GTK4 Pango node columns laid out on top of a
/// background `DrawingArea` that connects exact widget bounds with Bezier
/// splines and arrowheads colored from `Ink`. Guarantees crisp font scaling,
/// proper ellipsization, and zero overlapping nodes.
pub fn flow_canvas(columns: &gtk::Box, edges: Rc<RefCell<Vec<FlowEdge>>>) -> gtk::Overlay {
    let overlay = gtk::Overlay::new();
    overlay.add_css_class("k-flow-overlay");
    columns.set_hexpand(true);
    overlay.set_child(Some(columns));

    let bg = gtk::DrawingArea::new();
    bg.set_hexpand(true);
    bg.set_vexpand(true);
    bg.set_can_target(false);
    let ov_weak = overlay.downgrade();
    bg.set_draw_func(move |area, cr, _w, _h| {
        let Some(ov) = ov_weak.upgrade() else {
            return;
        };
        let ink = Ink::of(area);
        for edge in edges.borrow().iter() {
            let (Some(a), Some(b)) = (edge.from.compute_bounds(&ov), edge.to.compute_bounds(&ov))
            else {
                continue;
            };
            let x0 = (a.x() + a.width()) as f64;
            let y0 = (a.y() + a.height() * edge.from_y_frac as f32) as f64;
            let x1 = b.x() as f64;
            let y1 = (b.y() + b.height() * 0.5) as f64;
            if x1 <= x0 + 2.0 {
                continue;
            }
            let col = if edge.dashed {
                ink.idle
            } else {
                edge.tone.mark_ink(&ink)
            };
            let alpha = if edge.dashed { 0.80 } else { 0.90 };
            cr.set_source_rgba(col.0, col.1, col.2, alpha);
            cr.set_line_width(if edge.dashed { 1.3 } else { 1.8 });
            if edge.dashed {
                cr.set_dash(&[3.5, 3.0], 0.0);
            } else {
                cr.set_dash(&[], 0.0);
            }
            let end_x = if edge.arrow { x1 - 4.5 } else { x1 };
            let dx = (end_x - x0) * 0.55;
            cr.move_to(x0, y0);
            cr.curve_to(x0 + dx, y0, end_x - dx, y1, end_x, y1);
            let _ = cr.stroke();

            if edge.arrow {
                cr.set_dash(&[], 0.0);
                cr.move_to(x1, y1);
                cr.line_to(x1 - 5.5, y1 - 3.0);
                cr.line_to(x1 - 5.5, y1 + 3.0);
                cr.close_path();
                let _ = cr.fill();
            }
        }
    });
    overlay.add_overlay(&bg);
    // Queue a redraw after initial layout so compute_bounds has real coordinates.
    let bg_weak = bg.downgrade();
    columns.add_tick_callback(move |_, _| {
        if let Some(area) = bg_weak.upgrade() {
            area.queue_draw();
        }
        gtk::glib::ControlFlow::Break
    });
    overlay
}

/// Wrapping legend bar with solid or dashed colored line swatches.
pub fn legend_bar(items: &[(&str, Tone, bool)]) -> WrapBox {
    let wb = WrapBox::new(10, 3);
    wb.add_css_class("k-legend");
    for (text, tone, dashed) in items {
        let item = gtk::Box::new(gtk::Orientation::Horizontal, 5);
        let swatch = gtk::DrawingArea::new();
        swatch.set_content_width(14);
        swatch.set_content_height(10);
        swatch.set_valign(gtk::Align::Center);
        let t = *tone;
        let d = *dashed;
        swatch.set_draw_func(move |area, cr, w, h| {
            let ink = Ink::of(area);
            let col = if d { ink.idle } else { t.mark_ink(&ink) };
            cr.set_source_rgba(col.0, col.1, col.2, 0.95);
            cr.set_line_width(2.0);
            if d {
                cr.set_dash(&[3.0, 2.5], 0.0);
            }
            cr.move_to(0.0, h as f64 * 0.5);
            cr.line_to(w as f64, h as f64 * 0.5);
            let _ = cr.stroke();
        });
        let l = widgets::label(text, &["k-legend-label"]);
        l.set_valign(gtk::Align::Center);
        item.append(&swatch);
        item.append(&l);
        wb.append(&item);
    }
    wb
}

/// Aligned multi-column table grid with subtle header row.
pub fn table_grid(headers: &[&str], rows: Vec<Vec<gtk::Widget>>) -> gtk::Grid {
    let grid = gtk::Grid::new();
    grid.add_css_class("k-table");
    grid.set_column_spacing(8);
    grid.set_row_spacing(5);
    for (c, h) in headers.iter().enumerate() {
        let lbl = label(h, &["k-table-hdr"]);
        lbl.set_xalign(0.0);
        grid.attach(&lbl, c as i32, 0, 1, 1);
    }
    for (r, row) in rows.into_iter().enumerate() {
        for (c, cell) in row.into_iter().enumerate() {
            cell.set_valign(gtk::Align::Center);
            grid.attach(&cell, c as i32, (r + 1) as i32, 1, 1);
        }
    }
    grid
}

#[cfg(test)]
mod tests {
    fn has_hex_color(src: &str) -> Option<String> {
        let bytes = src.as_bytes();
        for i in 0..bytes.len() {
            if bytes[i] == b'#' {
                let mut j = i + 1;
                while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                    j += 1;
                }
                let len = j - (i + 1);
                let boundary = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
                if matches!(len, 3 | 4 | 6 | 8) && boundary {
                    return Some(src[i..j].to_string());
                }
            }
        }
        None
    }

    #[test]
    fn kit_and_stylesheet_have_no_hardcoded_hex_colors() {
        assert_eq!(
            has_hex_color(include_str!("style.css")),
            None,
            "style.css must use only @ba_* tokens"
        );
        assert_eq!(
            has_hex_color(include_str!("kit.rs")),
            None,
            "kit.rs must use only Ink tokens"
        );
    }
}
