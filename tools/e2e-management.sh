#!/usr/bin/env bash
# End-to-end check of the management driver (Tablet's driver on Windows and
# macOS) on Linux: the real daemon, bar and CLI with TABLET_DRIVER=management,
# starting tools/fake-openvpn2.py in place of openvpn. Needs jq. Never
# touches a real VPN.
#
#   tools/e2e-management.sh [path/to/tablet]      (default: target/debug/tablet)
set -euo pipefail

if [[ -z ${TABLET_E2E_INNER:-} ]]; then
  bin=$(realpath "${1:-target/debug/tablet}")
  [[ -x $bin ]] || { echo "e2e: no tablet at $bin (cargo build first)" >&2; exit 1; }
  exec env -u HYPRLAND_INSTANCE_SIGNATURE -u WAYLAND_DISPLAY -u SWAYSOCK -u NIRI_SOCKET \
    TABLET_E2E_INNER=1 TABLET_BIN="$bin" dbus-run-session -- "$0"
fi

here=$(cd "$(dirname "$0")" && pwd)
python=${PYTHON:-python3}
export DBUS_SYSTEM_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS
root=$(mktemp -d /tmp/tb-mg.XXXXXX)
export TABLET_RUNTIME_DIR=$root/run TABLET_STATE_DIR=$root/state TABLET_CONFIG_DIR=$root/config
export TABLET_DRIVER=management TABLET_OPENVPN=$here/fake-openvpn2.py
export XDG_CONFIG_HOME=$root/xdg
mkdir -p "$TABLET_CONFIG_DIR" "$root/bin" "$root/xdg"
tablet=$root/bin/tablet
cp "$TABLET_BIN" "$tablet"
printf '#!/bin/sh\nexit 0\n' > "$root/bin/tablet-board"
chmod +x "$root/bin/tablet-board"
echo "remote vpn.example.com 1194 udp" > "$root/work.ovpn"
# The sign-in page opener: it leaves the URL where the checks can see it.
printf '#!/bin/sh\necho "$1" >> %s/opened\n' "$root" > "$root/bin/opener"
chmod +x "$root/bin/opener"
cat > "$TABLET_CONFIG_DIR/config.toml" <<EOF2
[openvpn3]
start_timeout = 20
opener = "$root/bin/opener"

[network]
gantry_push = false
notify = false

[[profile]]
name = "work"
ovpn = "$root/work.ovpn"
EOF2

ask_daemon() {
  $python -c '
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10)
s.connect(sys.argv[1]); s.sendall(sys.argv[2].encode() + b"\n")
print(s.makefile().readline(), end="")
' "$TABLET_RUNTIME_DIR/tablet.sock" "$1"
}
pids=()
cleanup() {
  kill "${pids[@]}" 2>/dev/null || true
  ask_daemon '{"cmd":"quit"}' >/dev/null 2>&1 || true
  pkill -f "fake-openvpn2.py.*$root" 2>/dev/null || true
  rm -rf "$root"
}
trap cleanup EXIT

passed=0
fail() {
  echo "e2e: FAIL: $1" >&2
  echo "--- status" >&2; "$tablet" status >&2 || true
  echo "--- daemon.log" >&2; cat "$TABLET_STATE_DIR/daemon.log" >&2 || true
  exit 1
}
expect() {
  for _ in $(seq $((${3:-8} * 10))); do
    if eval "$2" >/dev/null 2>&1; then
      passed=$((passed + 1)); echo "ok   $1"; return
    fi
    sleep 0.1
  done
  fail "$1"
}
phase() { "$tablet" status --json | jq -r '.profiles[] | select(.name == "work") | .phase'; }
session() { "$tablet" status --json | jq -r ".profiles[0].session.$1"; }
lamp() { tail -1 "$root/bar.out" | jq -r '.class[0]'; }

"$tablet" bar > "$root/bar.out" &
pids+=($!)
expect "the bar starts the daemon" '[[ $(lamp) =~ ^(off|lan-ok|wifi-ok)$ ]]'
expect "the profile is off" '[[ $(phase) == off ]]'
expect "doctor knows the driver" '"$tablet" doctor'

FAKE_OPENVPN2_MODE=signin "$tablet" connect work > "$root/connect.out" 2>&1 || fail "connect: $(cat "$root/connect.out")"
expect "the sign-in page is opened" 'grep -q "https://vpn.example.com/auth/fake" "$root/opened"'
expect "the log never has the sign-in URL" '! grep -q "vpn.example.com/auth/fake" "$TABLET_STATE_DIR/daemon.log"'
expect "it connects" '[[ $(phase) == held ]]' 20
expect "the session is the management port's" '[[ $(session path) == mgmt:* ]]'
expect "the counters come through" '[[ $("$tablet" status --json | jq -r ".profiles[0].session.stats.BYTES_IN") -gt 0 ]]'
expect "the lamp is lit" '[[ $(lamp) == unchecked ]]'
expect "a note of it is kept" 'ls "$TABLET_STATE_DIR"/sessions/*.json'

"$tablet" disconnect work > "$root/dis.out" 2>&1 || fail "disconnect: $(cat "$root/dis.out")"
expect "disconnect ends it" '[[ $(phase) == off ]]' 12
expect "and the note goes" '! ls "$TABLET_STATE_DIR"/sessions/*.json'

# Cancelled while the sign-in page is open: its openvpn goes with it, and
# never brings up a tunnel nobody sees. The daemon's children read its
# environment, so the slow sign-in needs a daemon of its own.
ask_daemon '{"cmd":"quit"}' > /dev/null
export FAKE_OPENVPN2_MODE=slow-signin
"$tablet" restart > /dev/null
: > "$root/opened"
"$tablet" connect work > "$root/connect.out" 2>&1 || fail "connect: $(cat "$root/connect.out")"
expect "a slow sign-in is waited for" 'grep -q auth/fake "$root/opened"'
"$tablet" disconnect work > "$root/dis.out" 2>&1 || fail "cancel: $(cat "$root/dis.out")"
expect "cancelling a sign-in ends its openvpn" '! pgrep -f "fake-openvpn2.py.*$root"' 5
expect "and leaves nothing behind" '[[ -z $(ls "$TABLET_STATE_DIR/sessions") && $(phase) == off ]]'

echo "e2e (management): $passed checks passed"
