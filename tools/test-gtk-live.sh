#!/usr/bin/env bash
# Runs the live GTK4 Wi-Fi drawer regression test under Xvfb and an isolated
# D-Bus session so it never touches the desktop compositor or document portal.
set -euo pipefail

cd "$(dirname "$0")/.."

root=$(mktemp -d /tmp/tb-live.XXXXXX)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/rt" "$root/config" "$root/state" "$root/tablet"
chmod 700 "$root/rt"

# Set XDG_RUNTIME_DIR on dbus-run-session itself so services GTK activates
# never mount over the desktop's /run/user/<uid>/doc. Keep this shell alive
# (no exec) so the EXIT trap always removes $root.
env \
  -u WAYLAND_DISPLAY \
  -u HYPRLAND_INSTANCE_SIGNATURE \
  -u NIRI_SOCKET \
  -u ROADBED_SOCKET \
  -u ROADBED_SHELL_SOCKET \
  XDG_RUNTIME_DIR="$root/rt" \
  XDG_CONFIG_HOME="$root/config" \
  XDG_STATE_HOME="$root/state" \
  TABLET_RUNTIME_DIR="$root/rt/tablet" \
  TABLET_CONFIG_DIR="$root/tablet" \
  TABLET_STATE_DIR="$root/state" \
  GDK_BACKEND=x11 \
  GDK_DEBUG=no-portals \
  GIO_USE_VFS=local \
  GSETTINGS_BACKEND=memory \
  LIBGL_ALWAYS_SOFTWARE=1 \
  GSK_RENDERER=cairo \
  xvfb-run -a dbus-run-session -- \
  cargo test --locked -p tablet-board -- --ignored wifi_form_focus_and_dropout_live --nocapture
