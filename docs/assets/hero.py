#!/usr/bin/env python3
"""Writes docs/assets/hero.svg: the README's animated hero.

A 19 second loop on the suite's desk, the same Tuesday afternoon every
Lamproom hero shows, under the real waybar. An agent in a terminal runs
`tablet need work` for a Gradle build and the Tablet lamp turns amber with
the word asked; a click opens the drawer out of it with the request, and
Connect work starts openvpn3: the lamp pulses an ellipsis, then says sign in
while openvpn3 waits for the web sign-in, goes plain once the tunnel is up
and frost once both probes answered through it, and the build runs. Then
the server goes quiet: the probes fail twice, the lamp and the drawer turn
orange (stale), Reconnect brings it back, and the Checks and History tabs
show the probes, the tunnel's DNS, openvpn3's counters and what happened.
A click outside closes the drawer.

The bar, the drawer's look and the desk come from dot-files' herokit
(docs/bar/herokit, beside this checkout; DOT_FILES=<dir> points elsewhere):
the bar is drawn from the real waybar config, the drawer's sizes and colors
from bar-anchor's look.css and palette.rs and from this repo's
crates/tablet-board/src/style.css. The drawer below is built widget for
widget the way crates/tablet-board/src/drawer.rs builds it, with the words
crates/tablet-core/src/view.rs gives it, so the hero and the drawer change
together. dot-files' desktop tour runs the part above the panel mark to
show this drawer in its own hero.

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
# crates/tablet-board/src/drawer.rs, widget for widget. The look is
# bar-anchor's with Tablet's own stylesheet on top, as the drawer loads it.

LOOK = kit.Look(app_css=APP / "crates/tablet-board/src/style.css")
DRAWER_W = 400  # config.rs drawer.width
DOT, OK, BAD = "\u25cf", "\u2713", "\u2717"
GRAPH_SECS = 60  # drawer.rs: seconds of traffic the graph keeps
# A request's command or reason sits in a scrolled window, whose overlay
# scrollbar gives it GTK's minimum height: a one-line command is this tall,
# its text centered (the real drawer's --shot measures it so).
BOUNDED_MIN = 46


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
class Board:
    """What a snapshot puts in the drawer, for the one profile `work`."""
    lamp: str  # the snapshot's lamp: off, asking, connecting, signin, unchecked, held, stale
    phase: str  # the profile's: off, starting, signin, held, stale
    tab: str = "Now"
    ask: str = ""  # "waiting" (Connect or Not now), "accepted" (waits for the tunnel), "" none
    said: str = ""  # the notice line: what the last click did, for its 4 seconds
    since: str = ""  # how long it has been in its phase, for the headline
    session: str = ""  # the session's line: device, transport, since when
    reason: str = ""
    note: str = ""  # a held tunnel's dim line: "not checked yet"
    traffic: tuple = ()  # (in, out) bytes a second, a second apiece, oldest first
    checked: str = ""  # right of the rates: "2/2 probes ok just now"
    probes: tuple = ()
    counters: tuple = ("48 MB", "3.1 MB", 0, 0)  # in, out, keepalive timeouts, reconnects
    history: tuple = ()  # (profile and what, class, when, detail)


# The tour's moments, for the story below and dot-files' tour. The words,
# the order and the layout are what `tablet-board --shot` drew for
# snapshots holding these states (docs/bar/README.md in dot-files,
# "Checking a hero against its drawer").
PROBES_OK = (Probe("git.corp.example.com:22", True, 31), Probe("wiki.corp.example.com:443", True, 44))
PROBES_BAD = (Probe("git.corp.example.com:22", False, error="timed out"),
              Probe("wiki.corp.example.com:443", False, error="timed out"))
STALE_REASON = "openvpn3 says connected, but all 2 probes failed twice in a row"
# The first seconds of a tunnel: Gradle pulls its dependencies through it.
NEW = ((0, 0), (2400, 900), (38000, 4100), (180000, 9000))
BUILD = NEW + ((620000, 21000), (1400000, 86000), (1100000, 52000), (900000, 40000))
# The stale minute: what goes out gets nothing back.
STALE = BUILD + tuple((v, 1200) for v in (300000, 40000, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
HISTORY = (
    ("work connected", "frost", "14:32", ""),
    ("work stale", "burn", "14:31", STALE_REASON),
    ("work connected", "frost", "14:28", ""),
    ("work sign in", "caution", "14:28", "waiting for the web sign-in"),
    ("work disconnected", "idle", "yesterday 18:20", ""),
)
SIGNIN_SESSION = "udp \u00b7 session from 14:28"
HELD_SESSION = "tun0 \u00b7 udp \u00b7 session from 14:28"

OFF = Board("off", "off")
ASKED = Board("asking", "off", ask="waiting")
CONNECTING = Board("connecting", "starting", ask="accepted", since="1s",
                   reason="starting openvpn3")
SIGNIN = Board("signin", "signin", ask="accepted", session=SIGNIN_SESSION,
               reason="waiting for the web sign-in")
UNCHECKED = Board("unchecked", "held", ask="accepted", since="1s", session=HELD_SESSION, note="not checked yet",
                  traffic=NEW)
HELD = Board("held", "held", since="4s", session=HELD_SESSION, traffic=BUILD, checked="2/2 probes ok just now",
             probes=PROBES_OK)
STALE_B = Board("stale", "stale", since="1m", session="tun0 \u00b7 udp \u00b7 connected 14:28", reason=STALE_REASON,
                traffic=STALE, checked="0/2 probes ok just now", probes=PROBES_BAD)
RECONNECTING = Board("connecting", "starting", since="1s", reason="starting openvpn3")
AGAIN = Board("unchecked", "held", since="1s",
              session="tun0 \u00b7 udp \u00b7 session from 14:32", note="not checked yet", traffic=NEW)
BACK = Board("held", "held", since="4s", session="tun0 \u00b7 udp \u00b7 session from 14:32", traffic=BUILD,
             checked="2/2 probes ok just now", probes=PROBES_OK, history=HISTORY)
CHECKS = replace(BACK, tab="Checks")
HISTORY_B = replace(BACK, tab="History")


def phase_class(phase: str) -> str:
    """drawer.rs phase_class()."""
    return {"held": "frost", "off": "idle", "starting": "caution", "signin": "caution", "stale": "burn"}.get(phase, "stop")


def lamp_status(lamp: str) -> tuple[str, bool]:
    """drawer.rs lamp_status(): the header's color, and whether it is plain
    (up, and not proven yet)."""
    if lamp == "held":
        return "frost", False
    if lamp == "unchecked":
        return "idle", True
    if lamp in ("degraded", "connecting", "signin", "asking"):
        return "caution", False
    if lamp == "stale":
        return "burn", False
    if lamp in ("failed", "dropped", "broken"):
        return "stop", False
    return "idle", False


def chip_text(lamp: str) -> str:
    """view.rs chip()."""
    return {"unchecked": "not proven", "signin": "sign in", "asking": "asked"}.get(lamp, lamp)


def headline(b: Board) -> str:
    """view.rs headline(): what it is, and for how long."""
    return {"off": "", "held": f"held {b.since}", "signin": "sign in to go on",
            "starting": f"connecting {b.since}", "stale": f"stale {b.since}"}[b.phase]


def hints(b: Board) -> str:
    """view.rs hints(), as the footer's sentence."""
    keys = []
    primary = "accept" if b.ask == "waiting" else {"off": "connect", "stale": "reconnect",
                                                    "signin": "open sign-in"}.get(b.phase)
    if primary:
        keys.append(f"Enter {primary}")
    if b.ask == "waiting":
        keys.append("n not now")
    if b.phase != "off" and primary != "reconnect":
        keys.append("r reconnect")
    if b.phase in ("held", "stale"):
        keys.append("k check")
    return " \u00b7 ".join(keys + ["1-6 tabs", "Esc close"])


def label(text, cls=(), **kw) -> kit.Label:
    """drawer.rs label(): one line that ellipsizes, but for the small
    capitals."""
    cls = cls.split() if isinstance(cls, str) else list(cls)
    kw.setdefault("ellipsize", "t-label" not in cls)
    return kit.Label(text, cls, **kw)


def wrapped(text, cls=(), **kw) -> kit.Label:
    return kit.Label(text, cls, wrap=True, **kw)


def bounded(text, cls) -> kit.Label:
    """drawer.rs bounded(): wrapped text in a scrolled window."""
    return kit.Label(text, cls, wrap=True, size=(-1, BOUNDED_MIN))


def heading(left: str, right: str = "", extra=(), first=True) -> kit.Box:
    """drawer.rs heading(): small capitals, and something on the right."""
    kids = [label(left, "t-label", ellipsize=True, hexpand=True)]
    if right:
        kids.append(label(right, "t-label"))
    kids += list(extra)
    return kit.HBox(kids, 6, ["heading"] + ([] if first else [":not(:first-child)"]))


def mark_row(ok, text: str, right: str = "") -> kit.Box:
    """drawer.rs mark_row(): a mark, the text, a value on the right."""
    glyph, cls = {True: (OK, "go"), False: (BAD, "stop"), None: (DOT, "dim")}[ok]
    kids = [kit.Label(glyph, ["mark", cls], valign="start"), label(text, hexpand=True)]
    if right:
        kids.append(label(right, "dim num", xalign=1.0))
    return kit.HBox(kids, 8)


def card(children, *cls) -> kit.Box:
    return kit.VBox(children, 6, ["card", *cls])


def actions(buttons, spot_prefix="card") -> kit.Box:
    """A row of buttons in `.actions`: (label, what, primary)."""
    return kit.HBox([kit.Button(text, ["primary"] if primary else [], spot=f"{spot_prefix}:{what}")
                     for text, what, primary in buttons], 6, "actions")


class Graph(Widget):
    """drawer.rs graph(): the last minute of a device's traffic, in as a
    filled area and out as a fainter line, in the CSS color, with the peak
    overlaid at its top left."""
    node = "drawingarea"

    def __init__(self, traffic):
        super().__init__("graph", hexpand=True, size=(-1, 38))
        self.traffic = list(traffic)

    def draw_content(self, ctx, path, x, y, w, h):
        c = ctx.look.style(*path).color
        out = ctx.out
        out.append(f'<path d="M{x:.1f},{y + h - 0.5:.1f} H{x + w:.1f}" {c.with_alpha(0.25).paint("stroke")} '
                   'stroke-width="1"/>')
        pts = self.traffic
        if len(pts) >= 2:
            top = max(1024.0, *(max(i, o) for i, o in pts)) * 1.15
            step = w / (GRAPH_SECS - 1)
            x0 = x + w - step * (len(pts) - 1)

            def line(k):
                return " ".join(f"{x0 + step * n:.1f},{y + h - 1 - v[k] / top * (h - 3):.1f}" for n, v in enumerate(pts))

            out.append(f'<path d="M{x0:.1f},{y + h:.1f} L{line(0)} L{x + w:.1f},{y + h:.1f} Z" '
                       f'{c.with_alpha(0.22).paint()}/>')
            out.append(f'<path d="M{line(0)}" fill="none" {c.with_alpha(0.95).paint("stroke")} stroke-width="1.5"/>')
            out.append(f'<path d="M{line(1)}" fill="none" {c.with_alpha(0.45).paint("stroke")} stroke-width="1"/>')
        peak = max((max(i, o) for i, o in pts), default=0)
        text = f"last minute, peak {rate(peak)}" if peak > 0 else "last minute"
        st = ctx.look.style(*path[:-1], "overlay", "label.dim.peak.num")
        out.append(svg_text(x, y + REG.ascent * st.font_size, text, st.font_size, st.color, st.bold))


def profile_card(b: Board) -> kit.Box:
    """drawer.rs profile_card()."""
    pc = phase_class(b.phase)
    kids = [heading("WORK \u00b7 DEFAULT", extra=[label("off", "t-label phase idle")] if b.phase == "off" else [])]
    if headline(b):
        kids.append(label(headline(b), ["big", pc]))
    if b.session:
        kids.append(label(b.session, "dim"))
    elif b.phase == "off":
        kids.append(label("~/work.ovpn", "dim mono"))
    if b.reason and b.phase != "held":
        kids.append(wrapped(b.reason, ["reason", pc]))
    if b.note:
        kids.append(wrapped(b.note, "reason dim"))
    if b.phase in ("held", "stale"):
        down, up = b.traffic[-1] if b.traffic else (0, 0)
        kids.append(Graph(b.traffic))
        kids.append(kit.HBox([label(f"\u2193 {rate(down)}", "num"), label(f"\u2191 {rate(up)}", "num dim"),
                              label(b.checked, "num dim", hexpand=True, xalign=1.0)], 12))
    primary_ok = b.ask != "waiting"
    buttons = {
        "off": [("Connect", "connect", primary_ok)],
        "starting": [("Cancel", "end", False)],
        "signin": [("Open sign-in", "signin", True), ("Cancel", "end", False)],
        "held": [("Reconnect", "reconnect", False), ("Check now", "check", False), ("Disconnect", "end", False)],
        "stale": [("Reconnect", "reconnect", True), ("Check now", "check", False), ("Disconnect", "end", False)],
    }[b.phase]
    kids.append(actions(buttons))
    return card(kids, pc)


def checks_card(b: Board) -> kit.Box:
    """drawer.rs render_checks() for the one profile that is up."""
    rows = [heading("WORK \u00b7 PROBES", "CHECKED JUST NOW")]
    for p in b.probes:
        rows.append(kit.VBox([mark_row(p.ok, p.target, f"{p.ms} ms" if p.ok else "")] +
                             ([] if p.ok else [wrapped(p.error, "reason stop")]), 0))
    rows.append(heading("DNS ON TUN0", first=False))
    rows.append(mark_row(True, "10.8.0.2 10.8.0.3", "resolvers"))
    rows.append(mark_row(True, "~corp.example.com", "domains"))
    rows.append(heading("OPENVPN3'S COUNTERS", first=False))
    bin_, bout, keepalive, reconnects = b.counters
    rows.append(mark_row(None, f"{bin_} in, {bout} out", "transport"))
    rows.append(mark_row(True, "the server is talking"))
    rows.append(mark_row(None, f"{keepalive} keepalive timeouts, {reconnects} reconnects"))
    rows.append(actions([("Check now", "check", False)]))
    return card(rows)


def history_card(b: Board) -> kit.Box:
    """drawer.rs render_history()."""
    rows = [heading("WHAT HAPPENED", "NEWEST FIRST")]
    for what, cls, when, detail in b.history:
        rows.append(kit.HBox([label(what, ["what", cls], hexpand=True), label(when, "dim num")], 8))
        if detail:
            rows.append(wrapped(detail, "dim reason"))
    return card(rows)


def ask_box(b: Board) -> kit.Box:
    """drawer.rs render_ask(): the request, or the line that says an agent
    waits for the tunnel."""
    if b.ask == "accepted":
        return kit.VBox([wrapped("claude is waiting for work", "dim")], 8)
    if b.ask != "waiting":
        return kit.VBox([], 8, visible=False)
    return kit.VBox([card([
        heading("AGENT ASKING", "4s"),
        wrapped("claude wants work", "title"),
        bounded("$ ./gradlew assemble", "mono"),
        label("in ~/Sites/storefront", "dim"),
        bounded("\u201cNexus only answers on the VPN\u201d (the agent's reason, unverified)", "dim"),
        actions([("Connect work", "yes", True), ("Not now", "no", False)], "ask"),
    ], "ask")], 8)


def panel(b: Board) -> kit.Drawn:
    """drawer.rs Board::new() and render(): the header, the notice line,
    the request, the tabs, the tab's cards, the footer."""
    status, plain = lamp_status(b.lamp)
    plain_cls = ["plain"] if plain else []
    who = kit.VBox([kit.Label("TABLET", "brand"), kit.Label("work", "sub", ellipsize=True)], 0, hexpand=True,
                   valign="center")
    header = kit.HBox([kit.Label(DOT, ["lamp", status, *plain_cls], valign="center"), who,
                       kit.Label(chip_text(b.lamp), ["chip", status, *plain_cls], valign="center")], 10, "header")
    content = {"Now": profile_card, "Checks": checks_card, "History": history_card}[b.tab](b)
    body = [header, kit.notice(b.said), ask_box(b), kit.tabs(["Now", "Checks", "Doctor", "History"], b.tab),
            kit.VBox([content], 10), kit.footer(text=hints(b))]
    return kit.Panel(LOOK, "tablet", DRAWER_W, body, spacing=12).draw()


STATES = {"off": OFF, "asked": ASKED, "said": replace(CONNECTING, said="connecting work"), "connecting": CONNECTING, "signin": SIGNIN, "unchecked": UNCHECKED, "held": HELD,
          "stale": STALE_B, "reconnecting": RECONNECTING, "again": AGAIN, "back": BACK, "checks": CHECKS,
          "history": HISTORY_B}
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
    tab:<now|checks|doctor|history>, and the card's buttons as
    card:<connect|signin|reconnect|check|end>."""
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

T = 19.0  # loop seconds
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
CLICK_CHECKS = 12.8
CLICK_HISTORY = 14.6
CLICK_OUT = 16.4
RESET = 17.8  # the build is long done; the tunnel is let go
STILL = 8.0  # reduced motion: the drawer open, holding the tunnel

# The README's alt text says the same.
ALT = (
    "A dark desktop under a floating Gantry bar of frosted pills, whose Tablet network lamp is dim. In a terminal an "
    "agent runs tablet need work for a Gradle build, and the lamp turns amber with the word asked. A click opens "
    "the Tablet drawer out of it: the agent's request with its command, directory and unverified reason, Connect "
    "work and Not now, over the work profile, which is off. A click on Connect work starts openvpn3: the lamp "
    "pulses an ellipsis, then says sign in while openvpn3 waits for the web sign-in, goes plain once the tunnel "
    "is up and frost once both probes answered through it, and the drawer holds work with its traffic graph while "
    "the build runs in the terminal. The server goes quiet: the probes fail twice, the lamp says stale in orange "
    "and the drawer says openvpn3 says connected but all 2 probes failed twice in a row. A click on Reconnect "
    "brings it back. The Checks tab shows both probes, the resolvers and the routing-only zone on tun0 and "
    "openvpn3's counters; the History tab shows connected, stale, connected, sign in and an older disconnect. A "
    "click outside closes the drawer."
)

hero = kit.Hero(T, STILL, ALT, changes={
    # The bar names the focused window: the agent's terminal.
    "hyprland/window": [(0.0, "storefront")],
    "custom/tablet": [(ASK, "asking"), (CLICK_CONNECT + LAG, "connecting"), (SIGNIN_AT, "signin"), (UP, "unchecked"),
                      (PROVEN, "held"), (STALE_AT, "stale"), (CLICK_RECONNECT + LAG, "connecting"),
                      (UP2, "unchecked"), (PROVEN2, "held"), (RESET, "off")],
})
# The camera: the terminal, the drawer and the lamps under it, a faithful
# crop of the 1920x1080 desk from the gap left of the window title to the gap
# left of Timetable's clock.
VIEW_X, VIEW_R = 290, 1462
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
# then the Checks and History tabs. What a click did stays in the notice
# line for its 4 seconds, over whatever the drawer shows meanwhile.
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
