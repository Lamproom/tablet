#!/usr/bin/env python3
"""A fake community openvpn (2.6) for Tablet's management driver.

Takes openvpn's command line, opens the management interface it asks for
(one client at a time, password first, held until `hold release`, as the
real one does) and plays a session: a web sign-in, then connected, with
byte counts, until `signal SIGTERM`. Never opens a tunnel.

FAKE_OPENVPN2_MODE: `signin` (default: AUTH_PENDING with a WEB_AUTH page
for 1 s, then connected; `slow-signin` waits 6 s), `plain` (straight to connected) or `refuse` (the
server refuses the sign-in and openvpn exits).
"""
import os
import socket
import sys
import threading
import time

args = sys.argv[1:]
i = args.index("--management")
host, port, pwfile = args[i + 1], int(args[i + 2]), args[i + 3]
password = open(pwfile).read().splitlines()[0]
mode = os.environ.get("FAKE_OPENVPN2_MODE", "signin")

state = {"name": "WAIT", "detail": "", "held": True, "in": 0, "out": 0, "done": False}
lock = threading.Lock()
client = None


def now():
    return int(time.time())


def send(line):
    with lock:
        c = client
    if c is None:
        return
    try:
        c.sendall((line + "\r\n").encode())
    except OSError:
        pass


def set_state(name, detail="", local="", remote="", rport=""):
    state["name"], state["detail"] = name, detail
    if state.get("state_on"):
        send(f">STATE:{now()},{name},{detail},{local},{remote},{rport},,,")


def play():
    while state["held"]:
        time.sleep(0.05)
    set_state("RESOLVE")
    set_state("WAIT")
    set_state("AUTH")
    if mode == "refuse":
        send(">PASSWORD:Verification Failed: 'Auth'")
        set_state("EXITING", "auth-failure")
        finish()
        return
    if mode in ("signin", "slow-signin"):
        set_state("AUTH_PENDING", "timeout 300")
        send(">INFOMSG:WEB_AUTH::https://vpn.example.com/auth/fake")
        time.sleep(6.0 if mode == "slow-signin" else 1.0)
    set_state("GET_CONFIG")
    set_state("ASSIGN_IP", "", "10.8.0.6")
    set_state("CONNECTED", "SUCCESS", "10.8.0.6", "203.0.113.10", "1194")
    while not state["done"]:
        state["in"] += 4096
        state["out"] += 1024
        if state.get("bytecount"):
            send(f">BYTECOUNT:{state['in']},{state['out']}")
        time.sleep(0.5)


def finish():
    state["done"] = True
    time.sleep(0.2)
    os._exit(0)


def lines(f):
    """A client that hangs up, however rudely, is gone and no more."""
    try:
        yield from f
    except OSError:
        pass


def serve(c):
    global client
    c.sendall(b"ENTER PASSWORD:")
    f = c.makefile("r", encoding="utf-8", newline="\n")
    if f.readline().strip() != password:
        c.sendall(b"ERROR: bad password\r\n")
        c.close()
        return
    with lock:
        client = c
    send("SUCCESS: password is correct")
    send(">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info")
    if state["held"]:
        send(">HOLD:Waiting for hold release:0")
    for line in lines(f):
        cmd = line.strip().split()
        if not cmd:
            continue
        if cmd[0] == "state":
            if "on" in cmd:
                state["state_on"] = True
                send("SUCCESS: real-time state notification set to ON")
            if "all" in cmd or len(cmd) == 1:
                send(f"{now()},{state['name']},{state['detail']},,,,,,")
                send("END")
        elif cmd[0] == "bytecount":
            state["bytecount"] = int(cmd[1]) > 0
            send("SUCCESS: bytecount interval changed")
        elif cmd[0] == "hold" and cmd[1:] == ["release"]:
            state["held"] = False
            send("SUCCESS: hold release succeeded")
        elif cmd[0] == "signal" and cmd[1:] == ["SIGTERM"]:
            send("SUCCESS: signal SIGTERM thrown")
            set_state("EXITING", "SIGTERM")
            finish()
        else:
            send("ERROR: unknown command, enter 'help' for more options")
    with lock:
        client = None


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((host, port))
s.listen(4)
threading.Thread(target=play, daemon=True).start()
while True:
    c, _ = s.accept()
    try:
        serve(c)
    except OSError:
        pass
    with lock:
        client = None
    c.close()
