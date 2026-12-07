#!/usr/bin/env bash
# 463 — publishing a service must not drop the connections already through the box.
#
# A port-forward on the masquerade address reserves its port out of the dynamic range. That
# reservation used to be part of the session store's identity, so the commit that added a
# port-forward (and the one that removed it) built a new store: every established connection
# through the router went silent until it timed out. The reservation is now made on the store
# that is already there. This lab holds a server-push TCP connection open across both commits
# and checks, in order:
#
#   - the connection keeps receiving through the commit that adds the port-forward;
#   - the port-forward works;
#   - exactly one session is closed: the one a dynamic mapping held on the published port
#     (its replies now belong to the port-forward);
#   - the published port is not handed out while the rule exists;
#   - the connection keeps receiving through the commit that removes the port-forward;
#   - the port is dynamic again afterwards.
#
#   inside 10.0.0.10 (+.11 .12) ─ e463i (nat inside) teraplane e463w (nat outside) ─ wan 203.0.113.2
#   masquerade 10.0.0.0/24 -> 203.0.113.1
#   port-forward web : 203.0.113.1:8080 -> 10.0.0.10:80   (added, then removed)
source "$(dirname "$0")/../lib/common.sh"
T=e463
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

sesscount() {
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("sessActive", 0))
except Exception:
    print(-1)
' 2>/dev/null || echo -1
}
ticks() { grep -c '^T ' "$1" 2>/dev/null || true; }
# maxgap <log>: the longest silence in milliseconds, between two ticks or since the last one
# (a stream that died has no gap between its ticks, only a last tick long ago).
maxgap() {
    python3 - "$1" <<'PY'
import sys, time
ts = [float(l.split()[1]) for l in open(sys.argv[1]) if l.startswith("T ")] + [time.time()]
print(int(1000 * max((b - a for a, b in zip(ts, ts[1:])), default=99)))
PY
}
# receiving <desc> <log>: the stream delivers at least 3 more ticks within a second.
receiving() {
    local d="$1" log="$2" a b
    a=$(ticks "$log"); sleep 1; b=$(ticks "$log")
    [ "$b" -ge $((a + 3)) ] && pass "$d ($a -> $b ticks)" || fail "$d: the stream stalled ($a -> $b ticks)"
}
# extport_of <local ip:port>: the external port the wan server saw that client arrive from.
extport_of() { sed -n "s/^CONN $1 from 203\.0\.113\.1:\([0-9]*\)$/\1/p" "$RUNDIR/srv.log" | tail -1; }

section "Topology"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0; vlink ${T}w $T-wan eth0
for a in 10 11 12; do innns $T-in ip addr add 10.0.0.$a/24 dev eth0; done
innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

base() {
cat <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
EOF
}
{ base; echo 'nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }'; } >"$RUNDIR/plain.conf"
{ base; cat <<EOF
nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    port-forward web { protocol tcp; external 203.0.113.1 port 8080; internal 10.0.0.10 port 80; }
}
EOF
} >"$RUNDIR/published.conf"
# Boot from a copy: a commit rewrites the file the daemon booted from.
cp "$RUNDIR/plain.conf" "$RUNDIR/boot.conf"
start_teraplane "$RUNDIR/boot.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "inside reaches the wan through the masquerade" $T-in 203.0.113.2

# The wan server greets each client, logs where it arrived from, and then sends a tick every
# 200 ms for as long as the connection lives. The client sends its own address first so the
# server's log line can be matched to it.
cat >"$RUNDIR/srv.py" <<'PY'
import socket, sys, threading, time
log = open(sys.argv[1], "a", buffering=1)
def serve(c, peer):
    try:
        who = c.recv(64).decode().strip()
        log.write("CONN %s from %s:%d\n" % (who, peer[0], peer[1]))
        while True:
            c.sendall(b"tick\n"); time.sleep(0.2)
    except Exception as e:
        log.write("GONE %s:%d %r\n" % (peer[0], peer[1], e))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("203.0.113.2", 9000)); s.listen(16)
while True:
    c, peer = s.accept()
    threading.Thread(target=serve, args=(c, peer), daemon=True).start()
PY
cat >"$RUNDIR/cli.py" <<'PY'
import socket, sys, time
ip, port, logf = sys.argv[1], int(sys.argv[2]), sys.argv[3]
log = open(logf, "a", buffering=1)
c = socket.socket(); c.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
c.bind((ip, port)); c.settimeout(5); c.connect(("203.0.113.2", 9000))
c.sendall(("%s:%d\n" % (ip, port)).encode()); c.settimeout(None)
while True:
    d = c.recv(4096)
    if not d:
        log.write("END eof\n"); break
    for _ in range(d.count(b"\n")):
        log.write("T %.3f\n" % time.time())
PY
innns $T-wan python3 "$RUNDIR/srv.py" "$RUNDIR/srv.log" >/dev/null 2>&1 & _PIDS+=("$!")
http_server $T-in 10.0.0.10 80 "published"
sleep 0.5

section "two established connections: one ordinary, one whose mapping sits on port 8080"
innns $T-in python3 "$RUNDIR/cli.py" 10.0.0.10 40001 "$RUNDIR/a.log" >/dev/null 2>&1 & _PIDS+=("$!")
innns $T-in python3 "$RUNDIR/cli.py" 10.0.0.10 8080  "$RUNDIR/b.log" >/dev/null 2>&1 & _PIDS+=("$!")
sleep 1.5
receiving "the ordinary connection is receiving" "$RUNDIR/a.log"
receiving "the connection from source port 8080 is receiving" "$RUNDIR/b.log"
pb=$(extport_of 10.0.0.10:8080)
[ "$pb" = 8080 ] && pass "its mapping is on external port 8080 (the port about to be published)" \
    || fail "precondition: the masquerade put source port 8080 on external port '${pb:-none}', not 8080"
s0=$(sesscount)
info "sessions before publishing: $s0"

section "commit: add a port-forward on the masquerade address"
rc "$SOCK" config load "$RUNDIR/published.conf" >/dev/null 2>&1 || fail "config load (published) failed"
rc "$SOCK" commit -comment "publish web" >/dev/null 2>&1 && pass "the commit is accepted" || fail "the commit failed"
s1=$(sesscount)
info "sessions after publishing: $s1"
[ "$s1" -eq $((s0 - 1)) ] && pass "exactly one session was closed: the mapping on the published port ($s0 -> $s1)" \
    || fail "publishing a port changed the session count from $s0 to $s1 (want $((s0 - 1)))"
receiving "the ordinary connection kept receiving through the commit" "$RUNDIR/a.log"
expect_http "the published service answers on 203.0.113.1:8080" $T-wan "http://203.0.113.1:8080/"
b1=$(ticks "$RUNDIR/b.log"); sleep 1; b2=$(ticks "$RUNDIR/b.log")
[ "$b2" -eq "$b1" ] && pass "the old mapping on port 8080 no longer receives (the port belongs to the service)" \
    || fail "a dynamic mapping still receives on the published port ($b1 -> $b2 ticks)"

section "the published port is not handed out while the rule exists"
innns $T-in python3 "$RUNDIR/cli.py" 10.0.0.12 8080 "$RUNDIR/d.log" >/dev/null 2>&1 & _PIDS+=("$!")
sleep 1
pd=$(extport_of 10.0.0.12:8080)
[ -n "$pd" ] && [ "$pd" != 8080 ] && pass "a new connection from source port 8080 was translated to port $pd" \
    || fail "a new connection from source port 8080 got external port '${pd:-none}'"
receiving "and it receives" "$RUNDIR/d.log"

section "commit: remove the port-forward"
rc "$SOCK" config load "$RUNDIR/plain.conf" >/dev/null 2>&1 || fail "config load (plain) failed"
s2=$(sesscount)
rc "$SOCK" commit -comment "withdraw web" >/dev/null 2>&1 && pass "the commit is accepted" || fail "the commit failed"
s3=$(sesscount)
[ "$s3" -ge "$s2" ] && [ "$s2" -gt 0 ] && pass "withdrawing the service closed no session ($s2 -> $s3)" \
    || fail "withdrawing the service changed the session count from $s2 to $s3"
receiving "the ordinary connection kept receiving through the commit" "$RUNDIR/a.log"
receiving "so did the one opened while the port was published" "$RUNDIR/d.log"
expect_tcp_refused "203.0.113.1:8080 no longer reaches the inside host" $T-wan 203.0.113.1 8080

section "the port is dynamic again"
innns $T-in python3 "$RUNDIR/cli.py" 10.0.0.11 8080 "$RUNDIR/c.log" >/dev/null 2>&1 & _PIDS+=("$!")
sleep 1
pc=$(extport_of 10.0.0.11:8080)
[ "$pc" = 8080 ] && pass "a new connection from source port 8080 keeps its port again" \
    || fail "port 8080 did not return to the dynamic range (got '${pc:-none}')"
receiving "and it receives" "$RUNDIR/c.log"

section "the ordinary connection never went quiet"
g=$(maxgap "$RUNDIR/a.log"); n=$(ticks "$RUNDIR/a.log")
info "ordinary connection: $n ticks, longest silence ${g} ms"
[ "$g" -lt 1000 ] && pass "longest silence across both commits: ${g} ms" \
    || fail "the connection was silent for ${g} ms"
grep -q '^END' "$RUNDIR/a.log" && fail "the ordinary connection was closed" || pass "the ordinary connection is still open"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
