#!/usr/bin/env bash
# Draws the drawer for a saved snapshot into a PNG, without a desktop: under
# GTK's broadway backend, on a private bus, with a runtime directory of its own
# (the desktop portal GTK starts would otherwise mount over the real one's).
# Broadway's web server listens on a socket in there, never on the network.
#
#   tools/shot.sh out.png snapshot.json [now|wifi|wifi:select=<ssid>|wifi:hidden|map|checks|checks:why|doctor|history]
#
# The snapshot comes from `tablet status --json`. Optional env vars:
#   BOARD             path to tablet-board binary
#   WAYBAR_STYLE      waybar style.css to take the look from
#   TABLET_CONFIG     tablet config.toml fixture
#   PALETTE_CSS       bar-anchor palette.css override (e.g. Paper light theme)
#   BAR_ANCHOR_CONFIG bar-anchor config.toml (e.g. scale = "default" or "large")
#   BAR_ANCHOR_STYLE  bar-anchor style.css override (e.g. font-family)
set -euo pipefail
out=$(realpath -m "$1"); snap=$(realpath "$2"); tab=${3:-now}
here=$(cd "$(dirname "$0")/.." && pwd)
board=${BOARD:-$here/target/debug/tablet-board}
root=$(mktemp -d /tmp/tb-shot.XXXXXX)
trap 'kill "${pid:-}" 2>/dev/null || true; rm -rf "$root"' EXIT
mkdir -p "$root/rt" "$root/config/waybar" "$root/config/bar-anchor" "$root/tablet" "$root/state/lamproom"
chmod 700 "$root/rt"
[[ -z ${WAYBAR_STYLE:-} ]] || cp "$WAYBAR_STYLE" "$root/config/waybar/style.css"
[[ -z ${TABLET_CONFIG:-} ]] || cp "$TABLET_CONFIG" "$root/tablet/config.toml"
[[ -z ${PALETTE_CSS:-} ]] || cp "$PALETTE_CSS" "$root/state/lamproom/palette.css"
[[ -z ${BAR_ANCHOR_CONFIG:-} ]] || cp "$BAR_ANCHOR_CONFIG" "$root/config/bar-anchor/config.toml"
[[ -z ${BAR_ANCHOR_STYLE:-} ]] || cp "$BAR_ANCHOR_STYLE" "$root/config/bar-anchor/style.css"
export XDG_RUNTIME_DIR=$root/rt XDG_CONFIG_HOME=$root/config XDG_STATE_HOME=$root/state
export TABLET_RUNTIME_DIR=$root/rt/tablet TABLET_CONFIG_DIR=$root/tablet TABLET_STATE_DIR=$root/state
env -u WAYLAND_DISPLAY -u DISPLAY -u HYPRLAND_INSTANCE_SIGNATURE gtk4-broadwayd --unixsocket "$root/rt/http.sock" :9 > /dev/null 2>&1 &
pid=$!
for _ in $(seq 50); do [[ -S $root/rt/broadway10.socket ]] && break; sleep 0.1; done
env -u WAYLAND_DISPLAY -u DISPLAY -u HYPRLAND_INSTANCE_SIGNATURE \
  GDK_DEBUG=no-portals GIO_USE_VFS=local GDK_BACKEND=broadway BROADWAY_DISPLAY=:9 GSETTINGS_BACKEND=memory \
  timeout 30 dbus-run-session -- "$board" --shot "$out" "$snap" "$tab" 2> >(grep -v -i warning >&2)
