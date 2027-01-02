<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Lamproom/brand/main/lockups/tablet-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Lamproom/brand/main/lockups/tablet-light.svg">
    <img alt="Tablet" src="https://raw.githubusercontent.com/Lamproom/brand/main/lockups/tablet-dark.svg" height="64">
  </picture>
</p>

<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="A dark desktop under a floating Gantry bar of frosted pills, whose Tablet network lamp is green on Ethernet. In a terminal an agent runs tablet need work for a Gradle build, and the lamp turns amber with the word asked. A click opens the 6-tab Tablet drawer (Now, Wi-Fi, Map, Checks, Doctor, History): the agent&#x27;s request with its command, directory and unverified reason, Connect work and Not now, over the work profile, which is off. A click on Connect work starts openvpn3: the lamp pulses an ellipsis, then says sign in while openvpn3 waits for the web sign-in, goes plain once the tunnel is up and frost once both probes answered through it, and the drawer holds work with its dual-series traffic graph above the eno1 Ethernet card and egress strip while the build runs. The server goes quiet: the probes fail twice, the lamp says stale in orange, the Checks tab shows a badge count of 2, and the drawer says openvpn3 says connected but all 2 probes failed twice in a row. A click on Reconnect brings it back. The Wi-Fi tab shows the radio switch, search filter, connected Studio-5G card and Guest-Lobby row; the Map tab shows the 3-column HOST to interfaces to LAN/ISP/VPN topology, redacted egress IP and routes; the Checks tab shows both probes, tun0 DNS and openvpn3 counters; the History tab shows connected, stale, connected, sign in and an older disconnect grouped by day. A click outside closes the drawer and the lamp returns to green on Ethernet.">
</p>

<!-- docs -->
<p align="center"><a href="https://lamproom.github.io/tablet/"><b>Docs</b></a>: setup, every command and every config key, on one page.</p>
<!-- /docs -->

<p align="center">
  <b>A unified network and VPN control plane in your bar that only says connected when probes actually answer.</b><br>
  Ethernet, Wi-Fi (<code>iwd</code> and <code>NetworkManager</code>), openvpn3 and WireGuard tunnels,<br>
  live interface/route/DNS mapping, captive-portal checks, and 6-stage <code>tablet why</code> traces for agents.
</p>

<p align="center">
  <a href="https://github.com/Lamproom/tablet/releases/latest"><img src="https://img.shields.io/github/v/release/Lamproom/tablet?color=88c0d0&amp;label=release" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/status-early%20(0.7)-ebcb8b" alt="Early, version 0.7">
  <img src="https://img.shields.io/badge/Arch%20%2B%20Hyprland%20first-Linux%20%C2%B7%20Wayland-a3be8c" alt="Arch and Hyprland first; Linux with Wayland">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-b48ead" alt="MIT license"></a>
</p>

On a single-line railway a driver may only enter the section while carrying
the tablet, a metal token the signal box hands out one at a time, so two
trains never meet in the tunnel. [Switchyard](https://github.com/Lamproom/switchyard)
dispatches your work, [Roundhouse](https://github.com/Lamproom/roundhouse)
says whether the machine is fit to run it, [Signal Box](https://github.com/Lamproom/credential-broker)
hands out secrets, and Tablet says whether you are holding the token for the
private line.

## Why

My bar had a `vpn.sh` that grepped `openvpn3 sessions-list` for `Path:` every
30 seconds. Any session object counted as connected, so a session whose
sign-in the server had refused sat there for more than a day with a frost
lamp while nothing internal resolved. When an update bumped protobuf, the
AUR build of openvpn3 could no longer load its backend and the button did
nothing at all. When the tunnel dropped mid-session, my agents spent their
time on an "expired" Grafana session before anyone looked at `tun0`.
That script is what Tablet replaces.

- **The lamp tells the truth.** The daemon follows every openvpn3 session
  on the system bus (its signals, plus a read of its status every few
  seconds while one exists, since openvpn3 does not promise to signal every
  change). Frost means connected and a probe answered through it. Plain
  means connected with nothing to prove it works: not checked yet, or no
  probes. Amber means it is connecting, waiting on a sign-in, an agent is
  asking, or the checks found something wrong (the word says what). Red means failed or dropped,
  and stays red (through restarts and upgrades too) until you act or the
  tunnel is back.
- **Stale is a state.** openvpn3 can report `CONN_CONNECTED` for a session
  the server stopped answering long ago. A profile names a few hosts that
  must answer through the tunnel (**probes**); when every probe fails twice
  in a row while this machine has a network, or the server sends nothing for
  90 seconds after something went out (time without a network does not count), the tunnel is **stale**: orange lamp,
  the reason in the drawer, Reconnect one button away. Checks run a few
  seconds after connecting, every two minutes, right after a resume from
  suspend, and whenever you press the middle button.
- **It knows openvpn3 is broken before you click.** Tablet reads the
  libraries every openvpn3 binary asks for by name (`DT_NEEDED`) and looks
  for them where the dynamic linker would. When a package update removes one,
  the lamp says `rebuild` and the drawer names the library, the binary and
  the fix; a tunnel that is up is left alone rather than ended for one that
  could not start. It also spots openvpn3 services still running a binary
  that was replaced.
- **DNS is checked, and set when you want.** The tunnel's link in
  systemd-resolved must have the profile's resolvers and routing-only zones.
  With `apply_dns` Tablet adds what is missing (through polkit) when
  openvpn3's netcfg did not, leaving what it did set alone, on whatever
  interface the session reports, so a switch to kernel DCO and a new
  interface name changes nothing.
- **Agents ask instead of guessing.** `tablet why <host>` says which profile
  a name needs and whether it is up. `tablet need work -- ./gradlew build`
  runs the command once `work` is connected, and while it is not, the lamp
  turns amber and the drawer shows the request with Connect and Not now.
  Nothing connects until you click.
- **Physical links, Wi-Fi, and captive portals.** Netlink (`rtnetlink`) watches
  Ethernet and Wi-Fi links, addresses, routes, negotiated PHY speed/duplex, and
  drop counters with zero polling stalls. Wi-Fi works with both `iwd` (for
  `systemd-networkd` hosts) and `NetworkManager` without activating inactive
  services, passing passphrases straight to the backend Agent in memory without
  logging or persisting them. Optional HTTP 204 captive-portal checks keep
  redirect URLs private inside the daemon and expose `Open portal sign-in`.
- **WireGuard alongside openvpn3.** A profile can specify `wg = "wg0"` (or a
  config path) instead of `ovpn` to get the same probes, DNS checks, `why`, and
  `need` workflow.
- **Gantry native instrument and notifications.** Tablet emits carrier `aspect`
  and Wi-Fi signal `percentage` fields, and can push frames to Gantry's
  `lamps.sock` with `network.gantry_push` (Gantry and Waybar both read the JSON
  lines of `tablet bar`, so it is off by default). Trouble transitions (`link_down`, `link_degraded`, `portal`,
  `stale`, `dropped`, `failed`, waiting agent requests) notify over
  `org.freedesktop.Notifications`, and the ones that need you (a portal, an
  agent's request) have an Open button for the drawer.
- **It opens from the icon you clicked.** The drawer springs out of the bar
  on whichever monitor you clicked, with the same anchoring code as the other
  lamps, and looks and behaves like every other drawer of the suite (their
  shared look is bar-anchor's). Restyle every drawer at once in
  `~/.config/bar-anchor/style.css`, or Tablet's alone in
  `~/.config/tablet/style.css`; `theme.font` sets its font.

## What's in the drawer

**Now** shows any active captive-portal banner first, then a card per VPN
profile (trouble first: how long held/stale/down and why, interface, live traffic
graph, probe count, action buttons), followed by Ethernet and Wi-Fi link cards
and the non-VPN default-egress strip. An agent's request sits above the tabs
with its command, directory and unverified reason. **Wi-Fi** provides the radio
toggle, scan trigger, search filter, signal/band/security rows, hidden network
form, and inline `PasswordEntry` wiped immediately on submit. **Map** renders a
live Cairo topology graph colored from `bar-anchor`'s active palette, an
on-demand `Reveal` strip for public egress IP, outside-rule notes, and the
resolver/route table. **Checks** lists failures first, a unified probe matrix,
link resolvers and domains, openvpn3's counters, PHY link counters, and an
interactive 6-stage `tablet why` trace card. **Doctor** reports openvpn3's health, network stack
backends, LLMNR, polkit rule, and any overlapping legacy udev DNS hook.
**History** is what happened, newest first, kept in
`~/.local/state/tablet/history.jsonl`.

<kbd>Enter</kbd> presses the panel's primary button when there is one (accept
a waiting request, connect, reconnect what is in trouble, open a sign-in
page) and never ends a tunnel that works, <kbd>r</kbd> reconnects (twice for
a tunnel that works), <kbd>k</kbd> checks now, <kbd>w</kbd> jumps to Wi-Fi,
<kbd>Tab</kbd>, <kbd>Shift</kbd>+<kbd>Tab</kbd> and <kbd>1</kbd> to
<kbd>6</kbd> switch tabs, the arrows move among the buttons (then
<kbd>Enter</kbd> presses the focused one), <kbd>/</kbd> filters the Wi-Fi list, and <kbd>Esc</kbd> steps back (out of a
password, a form or the filter) and then closes it, as does a click outside (on Hyprland 0.55 or newer with its Lua config, the click
still lands where you aimed it). A key that is held down counts once, and a
button that has only just appeared ignores the click that was already on its
way. Reconnecting a tunnel that works takes a second press on the button too.

## Install

**On Arch**, add [Lamproom/pkgbuilds](https://github.com/Lamproom/pkgbuilds#install) to your paru config once, then:

```sh
paru -Sy --pkgbuilds && paru -S lamproom-tablet-bin
tablet doctor
```

The polkit rule below is at `/usr/share/doc/lamproom-tablet-bin/polkit/50-tablet.rules`.

Tablet is at 0.7. It runs on Linux with Wayland and drives
[openvpn3-linux](https://github.com/OpenVPN/openvpn3-linux) (the client for
OpenVPN's Access Server and CloudConnexa; on Arch it is the `openvpn3` AUR
package). Under Hyprland the drawer opens at the icon you clicked; under sway
and niri it opens on the monitor you clicked. The
[releases](https://github.com/Lamproom/tablet/releases) have binaries
for x86_64 Linux, built on Ubuntu 24.04 (the drawer needs
gtk4-layer-shell), and `tablet-x86_64-pc-windows-msvc.zip` for Windows. macOS
builds from source. To build it from source, with Rust 1.92 or newer:

```sh
# Arch: a compiler and pkgconf (base-devel), git, Rust (or rustup) and the
# drawer's libraries
sudo pacman -S --needed base-devel git rust gtk4 gtk4-layer-shell

git clone https://github.com/Lamproom/tablet
cd tablet
cargo build --release
install -Dm755 target/release/tablet target/release/tablet-board -t ~/.local/bin/
# The man page and your shell's completions (bash, zsh or fish).
install -Dm644 packaging/man/tablet.1 -t ~/.local/share/man/man1/
install -Dm644 packaging/completions/tablet.bash ~/.local/share/bash-completion/completions/tablet
install -Dm644 packaging/completions/_tablet -t ~/.local/share/zsh/site-functions/  # on your fpath
install -Dm644 packaging/completions/tablet.fish -t ~/.config/fish/completions/
```

Then, in this order:

1. Write `~/.config/tablet/config.toml` ([Config](#config)); a `name` and the
   path of your `.ovpn` file are enough to begin with.
2. Run `tablet doctor`, which says what is missing.
3. Add the module to waybar ([Waybar](#waybar)), and click it.

To upgrade, install the new binaries the same way. The running daemon,
drawer and bar module notice that their binary was replaced and switch to the
new one on the next event; `tablet restart` does it at once.

To let Tablet set a tunnel's DNS (`apply_dns`), set `DefaultRoute`, or trigger
explicit `systemd-networkd` DHCP renewals from the drawer, install
the polkit rule. It lets active local members of `wheel` make those exact
calls without a password:

```sh
sudo install -Dm644 packaging/polkit/50-tablet.rules /etc/polkit-1/rules.d/50-tablet.rules
```

The daemon starts the first time the bar runs `tablet bar`. To start it with
your session instead (recommended: it then outlives the bar, and every
command that finds it gone starts it through systemd again),
`systemctl --user enable --now tablet.service`. The package installs the
unit; for a build in `~/.local/bin`, copy
[`packaging/systemd/tablet.service`](packaging/systemd/tablet.service) to
`~/.config/systemd/user/` first and point `ExecStart` at
`%h/.local/bin/tablet`.

## Waybar

```jsonc
"custom/tablet": {
  "exec": "tablet bar",
  "return-type": "json",
  "on-click": "tablet toggle",
  "on-click-right": "tablet toggle --tab checks",
  "on-click-middle": "tablet check"
}
```

Put `"custom/tablet"` in one of your `modules-left`, `-center` or `-right`
lists and reload waybar (`pkill -SIGUSR2 waybar`). Write
`~/.local/bin/tablet` instead when it is there and not on waybar's `PATH`. A click opens the drawer,
which has the buttons that fit the state; the click itself never connects or
disconnects anything. A right-click opens it on the Checks tab and a
middle-click checks now. The module's classes are the lamp's state: `off`,
`lan-ok` (Ethernet online, no VPN), `wifi-ok` (Wi-Fi online, no VPN),
`held` (a probe answered through a VPN), `unchecked` (VPN connected, nothing to
prove it works), `degraded` (some probes fail, DNS is missing something, a LAN
probe failed, an Ethernet link negotiated below max speed, or the config is
broken; a second class says which: `tunnel`, `lan`, `link` or `config`), `portal` (captive portal sign-in required), `down` (no default route, a held tunnel included unless something still
answers through it),
`connecting`, `signin`, `asking`, `stale`, `failed`, `dropped`, `broken`
(openvpn3 cannot start) and `offline` (no daemon), plus `pulse` while it waits
on something:

```css
#custom-tablet.off, #custom-tablet.offline { color: #616e88; }
#custom-tablet.lan-ok, #custom-tablet.wifi-ok { color: #a3be8c; }
#custom-tablet.unchecked { color: #c5c8c6; }
#custom-tablet.held { color: #88c0d0; }
#custom-tablet.degraded, #custom-tablet.connecting,
#custom-tablet.signin, #custom-tablet.asking { color: #ebcb8b; }
#custom-tablet.stale, #custom-tablet.portal { color: #d08770; }
#custom-tablet.failed, #custom-tablet.dropped, #custom-tablet.broken, #custom-tablet.down { color: #bf616a; }
#custom-tablet.pulse { animation: tablet-pulse 1.2s ease-in-out infinite alternate; }
@keyframes tablet-pulse { to { opacity: 0.45; } }
```

## Config

`~/.config/tablet/config.toml`. One `[[profile]]` per VPN; everything else
is optional ([`packaging/examples/config.toml`](packaging/examples/config.toml)
has every key with its default). Commands that name no profile mean the
default one: the one with `default = true`, else the first.

**Zones** are the domains whose names only the VPN's own resolvers know.
Connect once and `resolvectl status` lists them with the resolvers under the
tunnel's interface; a `~` in front marks a routing-only domain (looked up
there, never added to a short name), and is not needed here. A tunnel for
everything has the zone `~.`. `tablet why` goes by them too. **Probes** are what makes the lamp frost: without one,
connected is all that is known.

```toml
[[profile]]
name = "work"
ovpn = "~/work.ovpn"
# What the tunnel's DNS should have; checked while connected.
dns = ["10.8.0.2"]
zones = ["corp.example.com"]
# Add them when openvpn3 did not (needs the polkit rule).
apply_dns = false
# Hosts that must answer through the tunnel; port 443 when left out.
probes = ["git.corp.example.com:22", "wiki.corp.example.com"]

# Names that never go through this tunnel, and what to do instead.
[[profile.outside]]
host = "*.cloud.example.com"
note = "public endpoints; use the cloud gateway, not the VPN"

[checks]
every = 120   # seconds between checks while connected
silence = 90  # seconds of nothing from the server before it is stale
grace = 90    # seconds connecting or reconnecting before it has failed

[doctor]
# What `tablet doctor --repair` and the drawer's Repair button run.
repair = "paru -S --rebuild openvpn3"
terminal = "kitty --hold sh -c"

[network]
backend = "auto" # auto, networkd, networkmanager, or netlink
lan_probes = ["192.0.2.1:53", "nas.lan:22"]
portal_url = ""
egress_url = ""
notify = true
gantry_push = false

[[network.peer]]
name = "nas"
host = "192.0.2.50"
note = "file server"
# optional = false  # true for devices that sleep or come and go
```

A session is matched to a profile by the file it was started from, so one
you start by hand with `openvpn3 session-start --config ~/work.ovpn` shows
up as `work` too. Sessions no profile claims are listed apart.

The config is reread within a moment of saving it. A mistake (an unknown
key, a probe that is not `host:port`, a resolver that is not an IP address,
two profiles with one `.ovpn`) changes nothing: the last config that worked stays in place, and the drawer
and `tablet doctor` say what is wrong.

## For agents

Commands with an exit status an agent can act on (75: the VPN, or this
machine's network, is the problem; 0: it is not; 1: something else, such as
a profile that does not exist; 2: a command line that makes no sense, so
nothing ran):

```sh
tablet why https://grafana.corp.example.com/d/abc
# grafana.corp.example.com needs work (zone corp.example.com). work is stale
# since 14:31: openvpn3 says connected, but all 2 probes failed twice in a
# row. This is the VPN, not the service.

tablet need work --reason "Nexus only answers on the VPN" -- ./mvnw verify
# Runs at once when work is held; otherwise asks on the bar and waits (5
# minutes by default, --timeout to change it).

tablet check   # every probe, the DNS and the counters, right now
tablet status --json
tablet doctor --json   # {"ok": ..., "checks": [{"name", "level", "detail"}]}
```

`tablet need` never connects on its own: the request waits for you to press
Connect in the drawer, which shows which program asked, the command, its
directory and the reason it gave. `tablet connect` is a command like any
other, so tell your agents to use `need` (and leave `connect` out of what
they may run): the web sign-in is still yours to finish.

A username and password, a one-time code or a smart card is openvpn3's to
ask for, in a terminal. The drawer says so, copies `openvpn3 session-auth`,
and runs it in `doctor.terminal` when that is set; a profile that must be
given a password as it starts is started by hand with `openvpn3
session-start`, and Tablet follows it from there.

## Commands

```
tablet connect [profile] [--wait] start a session (no profile: the default one)
tablet disconnect [profile|--all] end a profile's session, or every session
tablet reconnect [profile] [--wait]
tablet ack [profile]              dismiss a dropped or failed profile
tablet signin [profile]           open the waiting sign-in page again
tablet check [profile]            check now
tablet why <host|url> [--json]    6-stage trace: match, DNS, addr, route, probe, verdict
tablet map [--json]               interfaces, PHY speeds, routes and split DNS scopes
tablet wifi [scan|connect <ssid>|disconnect|forget <ssid>|on|off]
                                  manage Wi-Fi radio and networks
tablet portal                     open the waiting captive portal sign-in page
tablet need [profile] [--reason <text>] [--timeout <secs>] -- <command>...
tablet status [--json]            every profile, link, Wi-Fi and session
tablet history [--count <n>] [--json]
                                  what happened, newest first
tablet doctor [--repair] [--json] check openvpn3, backends, DNS, polkit and bar
tablet toggle | show | hide       the drawer (--tab now|wifi|map|checks|doctor|history)
tablet bar                        the waybar module
tablet daemon | restart [--force]
```

`man tablet` has the details; completions for bash, zsh and fish are in
`packaging/completions`.

## Platforms

Tablet is a Linux tool first: openvpn3-linux, systemd-resolved, waybar and
a layer-shell drawer are all Linux pieces. On Windows and macOS, the `tablet`
daemon and CLI drive community OpenVPN 2.x through its management interface:

| | Linux | Windows | macOS |
|---|---|---|---|
| Daemon and CLI | yes | yes (localhost port and token instead of a Unix socket) | yes |
| VPN driver | openvpn3 over D-Bus | OpenVPN 2.x management via the interactive service (`\\.\pipe\openvpn\service`) | OpenVPN 2.x management via Tablet's root helper (`sudo tablet helper install`) |
| Probes | yes | yes (plain TCP connects) | yes (plain TCP connects) |
| DNS check | systemd-resolved | not yet | not yet |
| Doctor | openvpn3's libraries and services | checks the OpenVPN interactive service pipe | checks Tablet's root helper socket |
| Waybar module, drawer | yes | no (Linux desktop pieces) | no (Linux desktop pieces) |

On Windows and macOS, `tablet connect`, `disconnect`, `status`, `history`,
`why`, `need` and `doctor` work with OpenVPN 2.x (including SAML web sign-in
and traffic counters). DNS checks are not wired up for the management driver
yet, and `TABLET_DRIVER=management` selects it on Linux for testing with
`tools/e2e-management.sh`.

## How it works

Tablet does not speak the VPN protocol. It starts sessions with
`openvpn3 session-start --config <file>` (which also opens the web sign-in
page), ends them with the session's `Disconnect` method, and reads the rest
from openvpn3's session manager on the system bus. It never starts openvpn3
just to ask it something: with no session manager running there is nothing to
read. Probes are plain TCP connects through the system resolver; Tablet also
looks at which interface each one goes out of, since an answer that did not
come through the tunnel proves nothing about it. The tunnel's
DNS comes from systemd-resolved's D-Bus API. The doctor reads ELF headers
and `/proc`; it runs no programs.

`docs/design.md` is the full spec: the states and what moves a profile
between them, the protocol, every config key and why it works the way it
does.

Sign-in URLs carry one-time tokens, so the daemon keeps them to itself: they
are in no log, no history and no `tablet status --json`. The server's name
and address show nowhere unless `drawer.addresses` is on, and are in no log
and no history even then.

## License

MIT
