#!/usr/bin/env python3
"""Writes docs/assets/hero.svg: the README's animated hero.

A 23 second loop on the suite's desk, the same Tuesday afternoon every
Lamproom hero shows, under the real Gantry bar. It starts online over
Ethernet (green Tablet lamp), then an agent in a terminal runs
`tablet need work` for a Gradle build and the lamp turns amber with the
word asked; a click opens the 6-tab drawer out of it with the request, and
Connect work starts openvpn3: the lamp pulses an ellipsis, then says sign in
while openvpn3 waits for the web sign-in, goes plain once the tunnel is up
and frost once both probes answered through it, and the build runs. Then
the server goes quiet: the probes fail twice, the lamp and the drawer turn
orange (stale) with a count badge on Checks, Reconnect brings it back, and
the Wi-Fi, Map, Checks and History tabs show wireless networks, the live
split-tunnel topology, the probe matrix and DNS/counters, and what
happened. A click outside closes the drawer.

The bar, the drawer's look and the desk come from dot-files' herokit
(docs/bar/herokit, beside this checkout; DOT_FILES=<dir> points elsewhere):
the bar is drawn from the real bar config, the drawer's sizes and colors
from bar-anchor's look.css and palette.rs and from this repo's
crates/tablet-board/src/style.css. The drawer below is built widget for
widget the way crates/tablet-board/src/drawer.rs and views.rs build it,
with the words crates/tablet-core/src/view.rs gives it, so the hero and
the drawer change together. dot-files' desktop tour runs the part above
the panel mark to show this drawer in its own hero.

Pure CSS animation inside the SVG, so GitHub plays it in an <img>. With
reduced motion it is a still of the open drawer holding the tunnel.

    python3 docs/assets/hero.py
"""

import os
import sys
from dataclasses import dataclass, replace
from pathlib import Path

sys.dont_write_bytecode = True  # leave no __pycache__ in dot-files
if "herokit" not in sys.modules:  # dot-files' build.py has it loaded already
    sys.path[:0] = [p for p in [os.environ.get("HEROKIT") or os.path.expanduser("~/Sites/herokit"), os.path.join(os.environ.get("DOT_FILES", os.path.expanduser("~/Sites/dot-files")), "docs/bar")] if os.path.isdir(p)]
import herokit as kit  # noqa: E402
from herokit.ui import REG, Widget, svg_text  # noqa: E402

APP = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------- the drawer
# crates/tablet-board/src/drawer.rs and views.rs, widget for widget. The look
# is bar-anchor's with Tablet's own stylesheet on top, as the drawer loads it.

LOOK = kit.Look(app_css=APP / "crates/tablet-board/src/style.css")
PAL_COLORS, _ = kit.palette()
DRAWER_W = 400  # config.rs drawer.width
DOT, OK, BAD = "\u25cf", "\u2713", "\u2717"
GRAPH_SECS = 60  # drawer.rs: seconds of traffic the graph keeps
TABS = ["Now", "Wi-Fi", "Map", "Checks", "Doctor", "History"]


def rate(n: float) -> str:
    """text.rs rate(): bytes a second, short, in powers of 1000."""
    if n < 1000:
        return f"{n:.0f} B/s"
    v, units, i = n / 1000, ["kB", "MB", "GB", "TB"], 0
    while v >= 1000 and i + 1 < len(units):
        v, i = v / 1000, i + 1
    return f"{v:.1f} {units[i]}/s" if v < 10 else f"{v:.0f} {units[i]}/s"


@dataclass(frozen=True)
class Probe:
    target: str
    ok: bool
    ms: int = 0
    error: str = ""


@dataclass(frozen=True)
class WifiRow:
    ssid: str
    rssi: int
    band: str
    security: str
    saved: bool = False


@dataclass(frozen=True)
class Board:
    """What a snapshot puts in the drawer, for the one profile `work`."""
    lamp: str  # lan-ok, wifi-ok, off, asking, connecting, signin, unchecked, held, stale, portal, down
    phase: str  # off, starting, signin, held, stale
    tab: str = "Now"
    ask: str = ""  # "waiting" (Connect or Not now), "accepted" (waits for the tunnel), "" none
    said: str = ""  # the notice line: what the last click did, for its 4 seconds
    since: str = ""  # how long it has been in its phase, for the headline
    session: str = ""  # the session's line: device, transport, since when
    reason: str = ""
    note: str = ""  # a held tunnel's dim line: "not checked yet"
    traffic: tuple = ()  # (in, out) bytes a second, a second apiece, oldest first
    checked: str = ""  # right of the rates: "2/2 probes ok"
    probes: tuple = ()
    counters: tuple = ("48 MB", "3.1 MB", 0, 0)  # in, out, keepalive timeouts, reconnects
    history: tuple = ()  # (day, profile and what, class, when, detail)
    checks_failed: int = 0


PROBES_OK = (Probe("git.corp.example.com:22", True, 31), Probe("wiki.corp.example.com:443", True, 44))
PROBES_BAD = (Probe("git.corp.example.com:22", False, error="timed out"),
              Probe("wiki.corp.example.com:443", False, error="timed out"))
STALE_REASON = "openvpn3 says connected, but all 2 probes failed twice in a row"
WIFI_ROWS = (
    WifiRow("Studio-5G", -52, "5 GHz", "WPA3", True),
    WifiRow("Guest-Lobby", -69, "2.4 GHz", "WPA2", False),
)
# The first seconds of a tunnel: Gradle pulls its dependencies through it.
NEW = ((0, 0), (2400, 900), (38000, 4100), (180000, 9000))
BUILD = NEW + ((620000, 21000), (1400000, 86000), (1100000, 52000), (900000, 40000))
# The stale minute: what goes out gets nothing back.
STALE = BUILD + tuple((v, 1200) for v in (300000, 40000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
HISTORY = (
    ("TODAY", "work connected", "frost", "14:32", ""),
    ("TODAY", "work stale", "burn", "14:31", STALE_REASON),
    ("TODAY", "work connected", "frost", "14:28", ""),
    ("TODAY", "work sign in", "caution", "14:28", "waiting for the web sign-in"),
    ("YESTERDAY", "work disconnected", "idle", "18:20", ""),
)
SIGNIN_SESSION = "udp \u00b7 session from 14:28"
HELD_SESSION = "tun0 \u00b7 udp \u00b7 session from 14:28"

OFF = Board("lan-ok", "off")
ASKED = Board("asking", "off", ask="waiting")
CONNECTING = Board("connecting", "starting", ask="accepted", since="1s",
                   reason="starting openvpn3")
SIGNIN = Board("signin", "signin", ask="accepted", session=SIGNIN_SESSION,
               reason="waiting for the web sign-in")
UNCHECKED = Board("unchecked", "held", ask="accepted", since="1s", session=HELD_SESSION, note="not checked yet",
                  traffic=NEW)
HELD = Board("held", "held", since="4s", session=HELD_SESSION, traffic=BUILD, checked="DNS ok",
             probes=PROBES_OK)
STALE_B = Board("stale", "stale", since="1m", session="tun0 \u00b7 udp \u00b7 connected 14:28", reason=STALE_REASON,
                traffic=STALE, checked="stale", probes=PROBES_BAD, checks_failed=2)
RECONNECTING = Board("connecting", "starting", since="1s", reason="starting openvpn3")
AGAIN = Board("unchecked", "held", since="1s",
              session="tun0 \u00b7 udp \u00b7 session from 14:32", note="not checked yet", traffic=NEW)
BACK = Board("held", "held", since="4s", session="tun0 \u00b7 udp \u00b7 session from 14:32", traffic=BUILD,
             checked="DNS ok", probes=PROBES_OK, history=HISTORY)
WIFI_B = replace(BACK, tab="Wi-Fi")
MAP_B = replace(BACK, tab="Map")
CHECKS = replace(BACK, tab="Checks")
HISTORY_B = replace(BACK, tab="History")


def phase_tone(phase: str) -> str:
    """drawer.rs phase_tone()."""
    return {"held": "frost", "off": "idle", "starting": "caution", "signin": "caution", "stale": "burn"}.get(phase, "stop")


def lamp_status(lamp: str) -> tuple[str, bool]:
    """drawer.rs lamp_status(): the header's color, and whether it is plain
    (up, and not proven yet)."""
    if lamp == "held":
        return "frost", False
    if lamp in ("lan-ok", "wifi-ok"):
        return "go", False
    if lamp == "unchecked":
        return "idle", True
    if lamp in ("degraded", "connecting", "signin", "asking"):
        return "caution", False
    if lamp in ("portal", "stale"):
        return "burn", False
    if lamp in ("failed", "dropped", "broken", "down"):
        return "stop", False
    return "idle", False


def chip_text(lamp: str) -> str:
    """view.rs chip()."""
    return {
        "connecting": "connecting",
        "broken": "openvpn3 broken",
        "portal": "captive portal",
        "down": "link down",
        "lan-ok": "lan ok",
        "wifi-ok": "wifi ok",
        "unchecked": "not proven",
        "signin": "sign in",
        "asking": "asked",
    }.get(lamp, lamp)


def subtitle(b: Board) -> str:
    """view.rs subtitle()."""
    if b.phase == "off":
        return "eno1 2.5G"
    return "work \u00b7 eno1 2.5G"


def headline(b: Board) -> str:
    """view.rs headline(): what it is, and for how long."""
    return {"off": "", "held": f"held {b.since}", "signin": "sign in to go on",
            "starting": f"connecting {b.since}", "stale": f"stale {b.since}"}[b.phase]


def hints_for_tab(b: Board) -> list[tuple[str, str]]:
    """view.rs hints_for_tab()."""
    keys: list[tuple[str, str]] = []
    primary = "accept" if b.ask == "waiting" else {"off": "connect", "stale": "reconnect",
                                                    "signin": "open sign-in"}.get(b.phase)
    if primary:
        keys.append(("Enter", primary))
    if b.ask == "waiting":
        keys.append(("n", "not now"))
    if b.phase != "off" and primary != "reconnect":
        keys.append(("r", "reconnect"))
    if b.tab == "Wi-Fi":
        keys.append(("arrows", "move"))
        keys.append(("/", "filter"))
    if b.tab in ("Now", "Checks", "Map"):
        keys.append(("k", "check"))
    if b.tab != "Wi-Fi":
        keys.append(("w", "wi-fi"))
    keys.append(("1-6", "tabs"))
    keys.append(("Esc", "close"))
    return keys


def label(text, cls=(), **kw) -> kit.Label:
    cls = cls.split() if isinstance(cls, str) else list(cls)
    kw.setdefault("ellipsize", "t-label" not in cls and "k-label" not in cls and "k-badge" not in cls)
    return kit.Label(text, cls, **kw)


def wrapped_hints(hints: list[tuple[str, str]]) -> kit.Box:
    """Two-line wrapping key-cap footer matching bar_anchor::kit::footer_hints."""
    def make_row(items: list[tuple[str, str]]) -> kit.Box:
        row: list[Widget] = []
        for i, (k, what) in enumerate(items):
            if i:
                row.append(kit.Label(" \u00b7 ", "sep"))
            row.append(kit.Label(k, "key"))
            row.append(kit.Label(f" {what}"))
        return kit.HBox(row, 0, halign="start")

    if len(hints) <= 4:
        return kit.VBox([make_row(hints)], 0, "footer")
    split = (len(hints) + 1) // 2
    return kit.VBox([make_row(hints[:split]), make_row(hints[split:])], 4, "footer")


def wrapped(text, cls=(), **kw) -> kit.Label:
    return kit.Label(text, cls, wrap=True, **kw)


class AccentBox(kit.Box):
    """Vertical Box that draws bar-anchor's 3px left accent stripe for `.k-card.k-tint`."""

    def __init__(self, children, spacing=6, cls=(), accent_token: str | None = None, **kw):
        super().__init__("v", children, spacing, cls, **kw)
        self.accent_token = accent_token

    def draw(self, ctx, path, x, y, w, h):
        super().draw(ctx, path, x, y, w, h)
        if self.accent_token:
            col = PAL_COLORS[self.accent_token]
            ctx.out.append(
                f'<rect x="{x:.1f}" y="{y + 3:.1f}" width="3" height="{max(0, h - 6):.1f}" '
                f'rx="1.5" {col.paint()}/>'
            )


def k_card(children, tone: str = "", emphasis: str = "quiet", spacing: int = 6) -> kit.VBox:
    cls = ["k-card", f"k-{emphasis}"]
    if tone:
        cls.append(f"k-{tone}")
    if emphasis == "tint" and tone in PAL_COLORS:
        return AccentBox(children, spacing, cls, accent_token=tone)
    return kit.VBox(children, spacing, cls)


def k_badge(text: str, tone: str = "", cls=()) -> kit.Label:
    extra = list(cls)
    return kit.Label(text, ["k-badge", *([f"k-{tone}"] if tone else []), *extra], valign="center", xalign=0.5)


def k_heading(left: str, right_widget: Widget | None = None, tone: str = "") -> kit.Box:
    kids: list[Widget] = [kit.Label(left, ["k-label", *([f"k-{tone}"] if tone else [])], hexpand=True, valign="center")]
    if right_widget is not None:
        kids.append(right_widget)
    return kit.HBox(kids, 6, "heading")


def mark_row(ok, text: str, right: str = "", right_tone: str = "") -> kit.Box:
    glyph, cls = {True: (OK, "k-go"), False: (BAD, "k-stop"), "warn": ("!", "k-caution"), None: (DOT, "dim")}[ok]
    kids: list[Widget] = [kit.Label(glyph, ["k-mark", cls], valign="start"), label(text, "k-mark-text", hexpand=True)]
    if right:
        rcls = ["k-mark-val", "num", f"k-{right_tone}" if right_tone else "dim"]
        kids.append(label(right, rcls, xalign=1.0))
    return kit.HBox(kids, 7, "k-mark-row")


def actions(buttons, spot_prefix="card") -> kit.Box:
    return kit.HBox([kit.Button(text, ["primary"] if primary else [], spot=f"{spot_prefix}:{what}")
                     for text, what, primary in buttons], 6, "actions")


class Graph(Widget):
    """drawer.rs graph(): dual-series RX (frost/stop) + TX (go) sparkline."""
    node = "drawingarea"

    def __init__(self, traffic, trouble: bool = False):
        super().__init__("graph", hexpand=True, size=(-1, 30))
        self.traffic = list(traffic)
        self.trouble = trouble

    def draw_content(self, ctx, path, x, y, w, h):
        rx_c = PAL_COLORS["stop"] if self.trouble else PAL_COLORS["frost"]
        tx_c = PAL_COLORS["go"]
        border = PAL_COLORS["border"]
        out = ctx.out
        for frac in (0.25, 0.5, 0.75):
            gy = round(y + h * frac) + 0.5
            out.append(f'<path d="M{x:.1f},{gy:.1f} H{x + w:.1f}" {border.with_alpha(0.30).paint("stroke")} stroke-width="1"/>')
        out.append(f'<path d="M{x:.1f},{y + h - 0.5:.1f} H{x + w:.1f}" {border.with_alpha(0.55).paint("stroke")} stroke-width="1"/>')
        pts = self.traffic
        if len(pts) >= 2:
            top = max(1024.0, *(max(i, o) for i, o in pts)) * 1.15
            step = w / (GRAPH_SECS - 1)
            x0 = x + w - step * (len(pts) - 1)

            def line(k):
                return " ".join(f"{x0 + step * n:.1f},{y + h - 1 - v[k] / top * (h - 3):.1f}" for n, v in enumerate(pts))

            out.append(f'<path d="M{x0:.1f},{y + h:.1f} L{line(0)} L{x + w:.1f},{y + h:.1f} Z" '
                       f'{rx_c.with_alpha(0.20).paint()}/>')
            out.append(f'<path d="M{line(0)}" fill="none" {rx_c.with_alpha(0.96).paint("stroke")} stroke-width="1.6"/>')
            out.append(f'<path d="M{line(1)}" fill="none" {tx_c.with_alpha(0.92).paint("stroke")} stroke-width="1.35"/>')


class WifiSignal(Widget):
    """views.rs wifi_signal(): 3-arc Cairo Wi-Fi signal strength glyph."""
    node = "drawingarea"

    def __init__(self, rssi_dbm: int, tone: str = "go"):
        super().__init__(size=(18, 15), valign="center")
        self.rssi = rssi_dbm
        self.tone = tone

    def draw_content(self, ctx, path, x, y, w, h):
        bars = 3 if self.rssi >= -55 else 2 if self.rssi >= -68 else 1 if self.rssi >= -80 else 0
        lit = PAL_COLORS.get(self.tone, PAL_COLORS["go"])
        dim = PAL_COLORS["border"]
        cx, cy = x + w * 0.5, y + h - 2.4
        import math
        a0, a1 = -math.pi * 0.75, -math.pi * 0.25
        for i, r in ((1, 4.1), (2, 7.2), (3, 10.3)):
            col, alpha = (lit, 0.96) if bars >= i else (dim, 0.45)
            x0, y0 = cx + r * math.cos(a0), cy + r * math.sin(a0)
            x1, y1 = cx + r * math.cos(a1), cy + r * math.sin(a1)
            ctx.out.append(
                f'<path d="M{x0:.1f},{y0:.1f} A{r:.1f},{r:.1f} 0 0 1 {x1:.1f},{y1:.1f}" '
                f'fill="none" {col.with_alpha(alpha).paint("stroke")} stroke-width="1.6" stroke-linecap="round"/>'
            )
        ctx.out.append(
            f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="1.4" {lit.with_alpha(0.98 if bars > 0 else 0.65).paint()}/>'
        )


class MiniSwitch(Widget):
    """Compact GTK switch representation for the Wi-Fi radio control strip."""
    node = "widget"

    def __init__(self, on: bool = True):
        super().__init__(size=(36, 20), valign="center")
        self.on = on

    def draw_content(self, ctx, path, x, y, w, h):
        go = PAL_COLORS["go"]
        border = PAL_COLORS["border"]
        well = PAL_COLORS["well"]
        bg = go.with_alpha(0.30) if self.on else well
        bc = go.with_alpha(0.80) if self.on else border.with_alpha(0.85)
        ctx.out.append(
            f'<rect x="{x + 0.5:.1f}" y="{y + 0.5:.1f}" width="{w - 1:.1f}" height="{h - 1:.1f}" '
            f'rx="{h / 2:.1f}" {bg.paint()} {bc.paint("stroke")} stroke-width="1"/>'
        )
        cx = x + w - h / 2 if self.on else x + h / 2
        knob = go if self.on else PAL_COLORS["dim"]
        ctx.out.append(f'<circle cx="{cx:.1f}" cy="{y + h / 2:.1f}" r="6.5" {knob.paint()}/>')


class TopologyDiagram(Widget):
    """views.rs render_map(): 3-column split-tunnel topology with drawn Bezier edges."""
    node = "drawingarea"

    def __init__(self):
        super().__init__(hexpand=True, size=(-1, 134))

    def draw_content(self, ctx, path, x, y, w, h):
        tile = PAL_COLORS["tile"]
        border = PAL_COLORS["border"]
        dim = PAL_COLORS["dim"]
        bright = PAL_COLORS["bright"]
        go = PAL_COLORS["go"]
        frost = PAL_COLORS["frost"]
        fg = PAL_COLORS["fg"]

        def box_node(nx, ny, nw, nh, title, sub, stroke_col, title_col):
            ctx.out.append(
                f'<rect x="{nx:.1f}" y="{ny:.1f}" width="{nw:.1f}" height="{nh:.1f}" rx="7" '
                f'{tile.paint()} {stroke_col.with_alpha(0.75).paint("stroke")} stroke-width="1"/>'
            )
            ctx.out.append(svg_text(nx + 7, ny + 14.5, title, 10.6, title_col, bold=True))
            ctx.out.append(svg_text(nx + 7, ny + 26.5, sub, 9.4, dim))

        def curve(x1, y1, x2, y2, col, arrow=False):
            mx = (x1 + x2) / 2
            ctx.out.append(
                f'<path d="M{x1:.1f},{y1:.1f} C{mx:.1f},{y1:.1f} {mx:.1f},{y2:.1f} {x2:.1f},{y2:.1f}" '
                f'fill="none" {col.with_alpha(0.82).paint("stroke")} stroke-width="1.4"/>'
            )
            if arrow:
                ctx.out.append(
                    f'<path d="M{x2 - 4:.1f},{y2 - 2.6:.1f} L{x2:.1f},{y2:.1f} L{x2 - 4:.1f},{y2 + 2.6:.1f}" '
                    f'fill="none" {col.with_alpha(0.88).paint("stroke")} stroke-width="1.3"/>'
                )

        # Column headers
        c0_x, c0_w = x + 2, 92
        c1_x, c1_w = x + (w - 94) / 2, 94
        c2_x, c2_w = x + w - 116, 114
        ctx.out.append(svg_text(c0_x, y + 10, "HOST", 9.6, dim, bold=True, spacing=0.6))
        ctx.out.append(svg_text(c1_x, y + 10, "INTERFACES", 9.6, dim, bold=True, spacing=0.6))
        ctx.out.append(svg_text(c2_x, y + 10, "DESTINATIONS", 9.6, dim, bold=True, spacing=0.6))

        # Edges (drawn beneath nodes)
        curve(c0_x + c0_w, y + 73, c1_x, y + 48, go)
        curve(c0_x + c0_w, y + 73, c1_x, y + 98, frost)
        curve(c1_x + c1_w, y + 42, c2_x, y + 32, go, arrow=True)
        curve(c1_x + c1_w, y + 54, c2_x, y + 71, fg.with_alpha(0.75), arrow=True)
        curve(c1_x + c1_w, y + 98, c2_x, y + 111, frost, arrow=True)

        # Nodes
        box_node(c0_x, y + 56, c0_w, 34, "HOST", "resolved \u00b7 2L/3R", frost, frost)
        box_node(c1_x, y + 31, c1_w, 34, "eno1", "2.5G \u00b7 gw", go, go)
        box_node(c1_x, y + 81, c1_w, 34, "tun0", "10.8.0.2", frost, frost)
        box_node(c2_x, y + 16, c2_w, 32, "LAN", "gw 192.0.2.1", go, go)
        box_node(c2_x, y + 55, c2_w, 32, "ISP EGRESS", "0.0/0 non-VPN", border, bright)
        box_node(c2_x, y + 95, c2_w, 32, "VPN work", "corp.example", frost, frost)


def peer_chip(name: str, status: str, tone: str = "go") -> kit.Box:
    return kit.HBox([
        kit.Label(name, "k-peer-text"),
        kit.Label(status, ["k-peer-text", "num", f"k-{tone}"]),
    ], 4, "k-peer-chip")


def ethernet_card(b: Board) -> kit.VBox:
    """views.rs now_network_cards() Ethernet card."""
    any_vpn_up = b.phase in ("starting", "signin", "held", "stale")
    emphasis = "quiet" if any_vpn_up else "outline"
    chips = kit.HBox([peer_chip("gw", f"1ms {OK}"), peer_chip("nas", f"2ms {OK}")], 5)
    btns = actions([("Check LAN", "lan:check", False), ("Renew DHCP", "lan:renew", False)], "net")
    return k_card([
        k_heading("ETHERNET \u00b7 IGC", k_badge("UP \u00b7 2.5G \u00b7 FULL", "go"), "go"),
        kit.HBox([label("eno1", "card-title mono", hexpand=True),
                  label("192.0.2.10 \u00b7 gw 192.0.2.1", "dim mono k-sub")], 8),
        chips,
        btns,
    ], "go", emphasis, spacing=4)


def egress_strip() -> kit.Box:
    """views.rs now_network_cards() default egress strip."""
    return kit.HBox([
        k_badge("EGRESS", "idle"),
        label("Default via eno1 (non-VPN)", "mono k-sub", hexpand=True),
    ], 7, "k-strip")


def profile_card(b: Board) -> kit.VBox:
    """drawer.rs profile_card()."""
    pt = phase_tone(b.phase)
    trouble = b.phase == "stale"
    emphasis = "tint" if trouble else ("outline" if b.phase in ("held", "signin") else "quiet")
    phase_lbl = b.phase.upper() if b.phase != "starting" else "CONNECTING"
    kids: list[Widget] = [k_heading("WORK \u00b7 DEFAULT", k_badge(phase_lbl, pt), pt)]
    if headline(b):
        kids.append(label(headline(b), ["big", f"k-{pt}"]))
    if b.session:
        kids.append(label(b.session, "dim mono k-sub"))
    elif b.phase == "off":
        kids.append(label("~/work.ovpn", "dim mono k-sub"))
    if b.phase != "off":
        kids.append(kit.HBox([
            k_badge("~corp.example.com", "frost" if b.phase in ("held", "stale") else "idle"),
            *([k_badge(f"apply_dns {OK}", "go")] if b.phase == "held" else []),
        ], 5, "k-badge-row"))
    if b.reason and b.phase != "held":
        kids.append(wrapped(b.reason, ["reason", f"k-{pt}"]))
    if b.note:
        kids.append(wrapped(b.note, "reason dim"))
    if b.phase in ("held", "stale"):
        down, up = b.traffic[-1] if b.traffic else (0, 0)
        peak = max((max(i, o) for i, o in b.traffic), default=0)
        pk_txt = f"peak {rate(peak)} \u00b7 60s" if peak > 0 else "60s"
        gwell = kit.VBox([
            kit.HBox([label(f"\u2193 {rate(down)}", "num mono k-frost k-sub"),
                      label(f"\u2191 {rate(up)}", "num mono k-go k-sub"),
                      label(pk_txt, "num mono dim peak", hexpand=True, xalign=1.0)], 8),
            Graph(b.traffic, trouble=trouble),
        ], 3, "k-graph-well")
        kids.append(gwell)
        if b.phase == "held" and b.probes:
            kids.append(mark_row(True, "2/2 probes ok \u00b7 just now", b.checked, "go"))
        elif b.phase == "stale":
            kids.append(mark_row(False, "0/2 probes ok (2 failed)", "stale", "stop"))
    primary_ok = b.ask != "waiting"
    buttons = {
        "off": [("Connect", "connect", primary_ok)],
        "starting": [("Cancel", "end", False)],
        "signin": [("Open sign-in", "signin", True), ("Cancel", "end", False)],
        "held": [("Reconnect", "reconnect", False), ("Check now", "check", False), ("Disconnect", "end", False)],
        "stale": [("Reconnect", "reconnect", True), ("Check now", "check", False), ("Disconnect", "end", False)],
    }[b.phase]
    kids.append(actions(buttons))
    return k_card(kids, pt, emphasis, spacing=5)


def now_page(b: Board) -> kit.VBox:
    kids: list[Widget] = [profile_card(b)]
    if b.ask != "waiting":
        kids.append(ethernet_card(b))
        if b.phase != "stale" and not b.said:
            kids.append(egress_strip())
    return kit.VBox(kids, 6)


def wifi_page(_b: Board) -> kit.VBox:
    """views.rs render_wifi(): radio strip, search filter, 2-line AP rows."""
    radio_bar = kit.HBox([
        kit.HBox([MiniSwitch(True), label("wlan0", "bright mono", valign="center"),
                  label("(iwd)", "dim mono k-sub", valign="center")], 7, hexpand=True, valign="center"),
        actions([("Scan", "scan", False), ("Hidden", "hidden", False)], "wifi"),
    ], 6, "k-radio-bar")
    filter_row = kit.HBox([
        kit.HBox([label("\uf002  Filter networks...", "dim k-sub", hexpand=True)], 6, "k-strip", hexpand=True),
        k_badge("2 found", "idle"),
    ], 6)
    active = WIFI_ROWS[0]
    active_card = k_card([
        kit.HBox([WifiSignal(active.rssi, "go"), label(active.ssid, "card-title mono", hexpand=True),
                  label(f"{active.rssi} dBm (92%)", "k-row-val num k-go")], 7),
        kit.HBox([k_badge("CONNECTED", "go"), k_badge(active.band, "frost"),
                  k_badge(active.security), k_badge("Auto", "go")], 5, "k-badge-row"),
        actions([("Disconnect", "disc", False), ("Forget", "forget", False)], "wifi"),
    ], "go", "outline", spacing=5)
    other = WIFI_ROWS[1]
    other_row = kit.HBox([
        WifiSignal(other.rssi, "idle"),
        kit.VBox([
            kit.HBox([label(other.ssid, "k-row-title mono", hexpand=True),
                      label(f"{other.rssi} dBm", "k-row-val dim num")], 6),
            kit.HBox([k_badge(other.band, "idle"), k_badge(other.security)], 4, "k-badge-row"),
        ], 3, hexpand=True),
        kit.Button("Select", ["flat-chip"], spot="wifi:select", valign="center"),
    ], 8, "k-row")
    return kit.VBox([radio_bar, filter_row, active_card, other_row], 8)


def map_page(_b: Board) -> kit.VBox:
    """views.rs render_map(): topology, legend, egress card, resolver table."""
    legend = kit.HBox([
        kit.HBox([label("\u2501", "k-go k-sub"), label("Link ok", "dim k-sub")], 3),
        kit.HBox([label("\u2501", "k-frost k-sub"), label("VPN ok", "dim k-sub")], 3),
        kit.HBox([label("\u2501", "dim k-sub"), label("ISP egress", "dim k-sub")], 3),
    ], 10)
    map_well = kit.VBox([TopologyDiagram(), legend], 4, "k-map-well")
    egress = k_card([
        k_heading("PUBLIC EGRESS (NON-VPN)", k_badge("REDACTED", "idle")),
        kit.HBox([label("Hidden until revealed", "mono bright", hexpand=True, valign="center"),
                  kit.Button("Reveal", ["flat-chip"], spot="map:egress", valign="center")], 8),
    ], "", "quiet", spacing=5)
    routes = k_card([
        k_heading("RESOLVER & ROUTES", k_badge("RESOLVED", "frost")),
        kit.HBox([label("corp.example.com", "mono k-sub bright", size=(158, -1)),
                  label("tun0", "mono k-sub k-frost", size=(52, -1)),
                  label("10.8.0.2", "mono k-sub dim", hexpand=True)], 6),
        kit.HBox([label("default", "mono k-sub", size=(158, -1)),
                  label("eno1", "mono k-sub dim", size=(52, -1)),
                  label("via 192.0.2.1", "mono k-sub dim", hexpand=True)], 6),
    ], "", "quiet", spacing=4)
    return kit.VBox([map_well, egress, routes], 8)


def checks_page(b: Board) -> kit.VBox:
    """drawer.rs render_checks() for the one profile that is up."""
    rows: list[Widget] = [k_heading("WORK \u00b7 PROBES", k_badge("CHECKED JUST NOW", "idle"))]
    for p in b.probes:
        rows.append(mark_row(p.ok, p.target, f"{p.ms} ms" if p.ok else "timed out", "go" if p.ok else "stop"))
    rows.append(kit.Label("DNS ON TUN0", "k-kicker"))
    rows.append(mark_row(True, "10.8.0.2 10.8.0.3", "resolvers"))
    rows.append(mark_row(True, "~corp.example.com", "domains"))
    rows.append(kit.Label("OPENVPN3'S COUNTERS", "k-kicker"))
    bin_, bout, keepalive, reconnects = b.counters
    rows.append(mark_row(None, f"{bin_} in, {bout} out", "transport"))
    rows.append(mark_row(True, "the server is talking", "", "go"))
    rows.append(mark_row(None, f"{keepalive} keepalive timeouts, {reconnects} reconnects"))
    rows.append(actions([("Check now", "check", False)]))
    return kit.VBox([k_card(rows, "", "quiet", spacing=5)], 8)


def history_page(b: Board) -> kit.VBox:
    """drawer.rs render_history()."""
    rows: list[Widget] = [k_heading("WHAT HAPPENED", k_badge("NEWEST FIRST", "idle"))]
    last_day = None
    for day, what, cls, when, detail in b.history:
        if day != last_day:
            last_day = day
            rows.append(kit.Label(day, "k-label"))
        rows.append(kit.HBox([
            kit.Label(DOT, ["k-mark", f"k-{cls}"], valign="center"),
            label(what, ["what", f"k-{cls}"], hexpand=True),
            label(when, "dim num k-sub"),
        ], 7))
        if detail:
            rows.append(kit.HBox([kit.Space(hexpand=False, size=(14, -1)),
                                  wrapped(detail, "dim reason", hexpand=True)], 0))
    return kit.VBox([k_card(rows, "", "quiet", spacing=4)], 8)


def ask_box(b: Board) -> kit.Box:
    """drawer.rs render_ask(): the request, or the line that says an agent
    waits for the tunnel."""
    if b.ask == "accepted":
        return kit.VBox([wrapped("claude is waiting for work", "dim")], 6)
    if b.ask != "waiting":
        return kit.VBox([], 6, visible=False)
    well = kit.VBox([label("$ ./gradlew assemble", "mono")], 0, "k-cmd-well")
    return kit.VBox([k_card([
        k_heading("AGENT ASKING", k_badge("4s", "caution"), "caution"),
        wrapped("claude wants work", "title"),
        well,
        label("in ~/Sites/storefront", "dim k-sub"),
        wrapped("\u201cNexus only answers on the VPN\u201d (the agent's reason, unverified)", "dim reason"),
        actions([("Connect work", "yes", True), ("Not now", "no", False)], "ask"),
    ], "caution", "tint", spacing=5)], 6)


def panel(b: Board) -> kit.Drawn:
    """drawer.rs Board::new() and render(): the header, the notice line,
    the request, the 6 compact tabs, the tab's cards, the footer."""
    status, plain = lamp_status(b.lamp)
    plain_cls = ["plain"] if plain else []
    who = kit.VBox([kit.Label("TABLET", "brand"), kit.Label(subtitle(b), "sub", ellipsize=True)], 0, hexpand=True,
                   valign="center")
    header = kit.HBox([kit.Label(DOT, ["lamp", status, *plain_cls], valign="center"), who,
                       kit.Label(chip_text(b.lamp), ["chip", status, *plain_cls], valign="center")], 10, "header")
    tab_items = [
        ("Checks", b.checks_failed, True) if (t == "Checks" and b.checks_failed > 0) else t
        for t in TABS
    ]
    tab_bar = kit.tabs(tab_items, b.tab, scroll=True)
    tab_bar.cls.append("compact")
    content = {
        "Now": now_page,
        "Wi-Fi": wifi_page,
        "Map": map_page,
        "Checks": checks_page,
        "History": history_page,
    }[b.tab](b)
    body = [header, kit.notice(b.said), ask_box(b), tab_bar,
            kit.VBox([content], 6), wrapped_hints(hints_for_tab(b))]
    return kit.Panel(LOOK, "tablet", DRAWER_W, body, spacing=8).draw()


STATES = {"off": OFF, "asked": ASKED, "said": replace(CONNECTING, said="connecting work"), "connecting": CONNECTING,
          "signin": SIGNIN, "unchecked": UNCHECKED, "held": HELD, "stale": STALE_B, "reconnecting": RECONNECTING,
          "again": AGAIN, "back": BACK, "wifi": WIFI_B, "map": MAP_B, "checks": CHECKS, "history": HISTORY_B}
# The suite's tour (dot-files' docs/bar/story.py) connects work from the
# drawer itself, with no agent asking: its moments by the names it uses.
TOUR = {"off": OFF, "signin": replace(SIGNIN, ask=""), "held": HELD, "stale": STALE_B, "reconnected": BACK,
        "checks": CHECKS}
# Each look by name, for `preview.py --panel tablet held` in dot-files.
PANELS = {k: (lambda b=b: panel(b)) for k, b in STATES.items()}


def draw_drawer(which):
    """One state of the drawer, a Board or its name in STATES, for
    dot-files' tour: (svg, height, spots), spots as (x, y, w, h) in the
    drawer's own coordinates: ask:yes and ask:no (the request),
    tab:<now|wi-fi|map|checks|doctor|history>, and the card's buttons."""
    p = panel(STATES[which] if isinstance(which, str) else which)
    return p.svg, p.h, p.spots


def center(spot):
    x, y, w, h = spot
    return x + w / 2, y + h / 2


# ---- end of the panel ----
# dot-files' bar hero (docs/bar/apps.py) runs everything above this line
# to draw the panel in its own tour, so keep the panel's code above it and
# the story below it.

from svgkit import CAUTION, DIM, FG, FROST, GO, Svg, at, visible_points  # noqa: E402

T = 23.0  # loop seconds
ASK = 0.9  # the agent's `tablet need` asks on the bar
CLICK_LAMP, OPEN = 1.8, 1.88
CLICK_CONNECT = 3.4
LAG = 0.1  # a click reaches the daemon and comes back as a snapshot
SIGNIN_AT = 4.4  # openvpn3 waits for the web sign-in
UP = 5.8  # signed in: the tunnel is up, nothing proven yet
PROVEN = 6.5  # both probes answered through it
SAID_FOR = 4.0  # drawer.rs NOTICE_FOR
STALE_AT = 8.6
CLICK_RECONNECT = 10.3
UP2 = 11.3
PROVEN2 = 11.9
CLICK_WIFI = 12.8
CLICK_MAP = 14.8
CLICK_CHECKS = 16.8
CLICK_HISTORY = 18.6
CLICK_OUT = 20.4
RESET = 21.8  # the build is long done; the tunnel is let go
STILL = 8.0  # reduced motion: the drawer open, holding the tunnel

# The README's alt text says the same.
ALT = (
    "A dark desktop under a floating Gantry bar of frosted pills, whose Tablet network lamp is green on Ethernet. "
    "In a terminal an agent runs tablet need work for a Gradle build, and the lamp turns amber with the word asked. "
    "A click opens the 6-tab Tablet drawer (Now, Wi-Fi, Map, Checks, Doctor, History): the agent's request with its "
    "command, directory and unverified reason, Connect work and Not now, over the work profile, which is off. A click "
    "on Connect work starts openvpn3: the lamp pulses an ellipsis, then says sign in while openvpn3 waits for the "
    "web sign-in, goes plain once the tunnel is up and frost once both probes answered through it, and the drawer "
    "holds work with its dual-series traffic graph above the eno1 Ethernet card and egress strip while the build runs. "
    "The server goes quiet: the probes fail twice, the lamp says stale in orange, the Checks tab shows a badge count "
    "of 2, and the drawer says openvpn3 says connected but all 2 probes failed twice in a row. A click on Reconnect "
    "brings it back. The Wi-Fi tab shows the radio switch, search filter, connected Studio-5G card and Guest-Lobby "
    "row; the Map tab shows the 3-column HOST to interfaces to LAN/ISP/VPN topology, redacted egress IP and routes; "
    "the Checks tab shows both probes, tun0 DNS and openvpn3 counters; the History tab shows connected, stale, "
    "connected, sign in and an older disconnect grouped by day. A click outside closes the drawer and the lamp "
    "returns to green on Ethernet."
)

hero = kit.Hero(T, STILL, ALT, changes={
    # The bar names the focused window: the agent's terminal.
    "hyprland/window": [(0.0, "storefront")],
    "custom/tablet": [(0.0, "lan-ok"), (ASK, "asking"), (CLICK_CONNECT + LAG, "connecting"), (SIGNIN_AT, "signin"),
                      (UP, "unchecked"), (PROVEN, "held"), (STALE_AT, "stale"), (CLICK_RECONNECT + LAG, "connecting"),
                      (UP2, "unchecked"), (PROVEN2, "held"), (RESET, "lan-ok")],
})
# The camera: the terminal, the drawer and the lamps under it, a faithful
# crop of the 1920x1080 desk from the gap left of the window title to the gap
# left of Timetable's clock.
VIEW_X, VIEW_R = 276, 1476
hero.view(kit.View(VIEW_X, 1080 - (VIEW_R - VIEW_X) * kit.CANVAS_H / kit.CANVAS_W, VIEW_R - VIEW_X))

# The terminal the agent works in.
TX, TY, TW, TH = 460, 572, 458, 440
hero.window(TX, TY, TW, TH, "kitty \u00b7 claude \u00b7 ~/Sites/storefront")
svg: Svg = hero.svg


def term(y, s, color=FG, spans=None, bold=False):
    """A terminal line, shown during `spans` (always, without)."""
    if spans:
        name = svg.keyframes("opacity", visible_points(spans, fade=0.05, loop=T))
        svg.add(f'<g class="a" style="animation-name:{name}" opacity="{1 if at(spans, STILL) else 0}">')
    svg.text(TX + 18, y, s, 12, color, 700 if bold else 400)
    if spans:
        svg.add("</g>")


y = TY + 66
term(y, "\u25cf I'll build it; Nexus is on the corporate VPN.", DIM)
y += 30
cmd = [(0.3, RESET)]
term(y, "$ tablet need work \\", FROST, cmd)
term(y + 20, '    --reason "Nexus only answers on the VPN" \\', FROST, cmd)
term(y + 40, "    -- ./gradlew assemble", FROST, cmd)
# What `tablet need` says (crates/tablet/src/cli.rs need()).
term(y + 66, "tablet: work is off; asking on the bar (the lamp is amber)", CAUTION, [(ASK, RESET)])
term(y + 92, "tablet: work is connected; running ./gradlew assemble", GO, [(PROVEN + 0.1, RESET)])
term(y + 118, "> Task :app:compileKotlin", DIM, [(PROVEN + 0.5, RESET)])
term(y + 138, "> Task :app:assemble", DIM, [(PROVEN + 0.9, RESET)])
term(y + 164, "BUILD SUCCESSFUL in 41s", GO, [(PROVEN + 1.4, RESET)], bold=True)

# The drawer: the request, the tunnel coming up, going stale and back,
# then the Wi-Fi, Map, Checks and History tabs. What a click did stays in
# the notice line for its 4 seconds, over whatever the drawer shows meanwhile.
STORY = [
    (0.0, ASKED),
    (CLICK_CONNECT + LAG, CONNECTING),
    (SIGNIN_AT, SIGNIN),
    (UP, UNCHECKED),
    (PROVEN, HELD),
    (STALE_AT, STALE_B),
    (CLICK_RECONNECT + LAG, RECONNECTING),
    (UP2, AGAIN),
    (PROVEN2, BACK),
    (CLICK_WIFI + LAG, WIFI_B),
    (CLICK_MAP + LAG, MAP_B),
    (CLICK_CHECKS + LAG, CHECKS),
    (CLICK_HISTORY + LAG, HISTORY_B),
]
SAID = [(CLICK_CONNECT + LAG, "connecting work"), (CLICK_RECONNECT + LAG, "reconnecting work")]


def board_at(t: float) -> Board:
    b = [b for s, b in STORY if s <= t][-1]
    for s, text in SAID:
        if s <= t < s + SAID_FOR:
            b = replace(b, said=text)
    return b


cuts = sorted({s for s, _ in STORY} | {s for s, _ in SAID} | {s + SAID_FOR for s, _ in SAID})
drawn = {}
looks = []
for t in cuts:
    b = board_at(t)
    if b not in drawn:
        drawn[b] = panel(b)
    if not looks or looks[-1][1] is not drawn[b]:
        looks.append((t, drawn[b]))
drawer = hero.panel("custom/tablet", looks, OPEN, CLICK_OUT + 0.05)
hero.click(CLICK_LAMP, "custom/tablet")
hero.click(CLICK_CONNECT, drawer.point("ask:yes", CLICK_CONNECT))
hero.press(drawer, "ask:yes", CLICK_CONNECT)
hero.click(CLICK_RECONNECT, drawer.point("card:reconnect", CLICK_RECONNECT))
hero.press(drawer, "card:reconnect", CLICK_RECONNECT)
hero.click(CLICK_WIFI, drawer.point("tab:wi-fi", CLICK_WIFI))
hero.press(drawer, "tab:wi-fi", CLICK_WIFI)
hero.click(CLICK_MAP, drawer.point("tab:map", CLICK_MAP))
hero.press(drawer, "tab:map", CLICK_MAP)
hero.click(CLICK_CHECKS, drawer.point("tab:checks", CLICK_CHECKS))
hero.press(drawer, "tab:checks", CLICK_CHECKS)
hero.click(CLICK_HISTORY, drawer.point("tab:history", CLICK_HISTORY))
hero.press(drawer, "tab:history", CLICK_HISTORY)
# Between clicks the cursor waits in the terminal, watching the build.
PARK = (TX + TW - 70, TY + TH - 60)
hero.hover(CLICK_CONNECT + 1.2, PARK)
hero.hover(CLICK_RECONNECT - 1.1, PARK)
# Outside: the desk above the History tab's shorter drawer.
hero.click(CLICK_OUT, (drawer.x + 260, 620))
hero.rest = hero.to_canvas(PARK, 0)

out = hero.render()
Path(__file__).with_name("hero.svg").write_text(out, encoding="utf-8")
print(f"wrote hero.svg ({len(out) // 1024} KB); drawer {DRAWER_W}x{max(d.h for _, d in looks):.0f} at "
      f"({drawer.x:.0f}, {drawer.bottom - max(d.h for _, d in looks):.0f})")
