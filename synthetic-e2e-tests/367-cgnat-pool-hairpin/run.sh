#!/usr/bin/env bash
# 367 — carrier-grade NAT through a POOL: hairpinning between two subscribers, and
# per-rule attribution. Both were broken in exactly the configuration a CGN runs.
#
# A cgnat rule compiles with no external address of its own — the port space picks one
# out of the pool — and two things in the dataplane used to answer questions by
# comparing against that (absent) address:
#
#   * "is this destination one of mine?", which gates the hairpin REPLY path. Answered
#     no for every pool address, so a hairpinned request arrived and the answer never
#     came back.
#   * "which rule owns this returning flow?", answered by matching the external address,
#     so every return packet on the box was credited to the first rule.
#
# So this scenario is shaped like the deployment: a pool, two rules, and two
# subscribers talking to each other through their public addresses.
#
#   sub-a 100.64.0.10 ┐                                          ┌ wan 203.0.113.2/30
#   sub-b 100.64.1.11 ┴─ e367i (nat inside) teraplane e367w (nat outside, 203.0.113.1/30)
#                        pool 198.51.100.64/29, ROUTED to the router
#
# `rule-idle` matches a prefix nobody uses. It is the control: after the traffic below,
# a rule with no subscribers behind it must report no packets. It reported all of the
# return traffic on the box before the fix.
source "$(dirname "$0")/../lib/common.sh"
T=e367
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

# extfor prints the external addr:port one subscriber's first session was translated to.
extfor() {
    rc "$SOCK" -json show nat sessions -inside "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
for s in (d.get("sessions") or []):
    if s.get("external"):
        print(s["external"]); break
' 2>/dev/null
}
rulehits() { # rule name
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c "
import json, sys
try:
    for r in (json.load(sys.stdin).get('rules') or []):
        if r.get('name') == '$1':
            print(r.get('hits', 0)); break
    else: print(0)
except Exception:
    print(0)
" 2>/dev/null || echo 0
}
natfield() { # top-level field of show nat
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c "
import json, sys
try:
    print(json.load(sys.stdin).get('$1', 0))
except Exception:
    print(0)
" 2>/dev/null || echo 0
}

section "Topology (two subscribers in different prefixes behind one pool)"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
innns $T-subs ip addr add 100.64.0.10/24 dev eth0
innns $T-subs ip addr add 100.64.1.11/24 dev eth0
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i {
        driver afpacket;
        address 100.64.0.1/24;
        address 100.64.1.1/24;
        nat inside;
    }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat rule-a    { from 100.64.0.0/24; pool public; }
    cgnat rule-b    { from 100.64.1.0/24; pool public; }
    cgnat rule-idle { from 100.65.0.0/24; pool public; }
    timeouts { udp 300; tcp-transitory 60; tcp-closed 5; icmp 60; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-subs ping -c1 -W1 100.64.0.1 >/dev/null 2>&1
innns $T-subs ping -c1 -W1 100.64.1.1 >/dev/null 2>&1

section "the new timeout knobs are accepted and reported"
expect_show "tcp-transitory is in the config"     "$SOCK" "tcp-transitory 60" -- show config
expect_show "tcp-closed is in the config"         "$SOCK" "tcp-closed 5"      -- show config
expect_show "the live timeouts include them"      "$SOCK" "tcp-transitory"    -- show nat

section "subscriber B acquires a public mapping"
# B talks to the internet once. That is what gives it a public identity: under
# endpoint-independent mapping the port belongs to the socket, so the mapping
# outlives the flow and is what a hairpinned peer can reach it on.
innns $T-subs bash -c 'echo hello | timeout 2 nc -u -w1 -p 6000 -s 100.64.1.11 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 0.5
extb=$(extfor 100.64.1.11)
if [ -n "$extb" ]; then
    pass "subscriber B is reachable at $extb"
else
    fail "subscriber B got no mapping"; finish; exit 1
fi
extb_addr=${extb%:*}; extb_port=${extb##*:}
case "$extb_addr" in
    198.51.100.6[4-9]|198.51.100.7[01]) pass "B's public address came from the pool" ;;
    *) fail "B's external $extb_addr is not a pool address" ;;
esac

section "hairpin: A reaches B by its PUBLIC address, and the answer comes back"
# The whole round trip in one place, because a half-working hairpin is the
# failure mode: the request arrives, the reply is dropped, and the application
# just hangs.
innns $T-subs python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("100.64.1.11", 6000)); s.settimeout(8)
try:
    data, peer = s.recvfrom(2048)
    print("SERVER-SAW", peer[0], peer[1], flush=True)
    s.sendto(b"pong", peer)
except Exception as e:
    print("SERVER-TIMEOUT", e, flush=True)
' >"$RUNDIR/server.out" 2>&1 &
srv=$!
sleep 0.7

innns $T-subs python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("100.64.0.10", 7000)); s.settimeout(6)
s.sendto(b"ping", (sys.argv[1], int(sys.argv[2])))
try:
    data, peer = s.recvfrom(2048)
    print("CLIENT-GOT", data.decode(), peer[0], peer[1])
except Exception as e:
    print("CLIENT-TIMEOUT", e)
' "$extb_addr" "$extb_port" >"$RUNDIR/client.out" 2>&1
wait $srv 2>/dev/null || true

srvline=$(cat "$RUNDIR/server.out" 2>/dev/null)
cliline=$(cat "$RUNDIR/client.out" 2>/dev/null)
info "server: ${srvline:-<nothing>}"
info "client: ${cliline:-<nothing>}"

set -- $srvline
if [ "$1" = "SERVER-SAW" ]; then
    pass "the hairpinned request reached B"
    case "$2" in
        198.51.100.6[4-9]|198.51.100.7[01])
            pass "B sees A's PUBLIC address ($2), not its private one (RFC 4787 REQ-12)" ;;
        *)
            fail "B sees A as $2: it would answer a private address and the reply would bypass the NAT" ;;
    esac
else
    fail "the hairpinned request never reached B"
fi

set -- $cliline
if [ "$1" = "CLIENT-GOT" ]; then
    pass "the hairpinned reply came back to A"
    if [ "$3" = "$extb_addr" ] && [ "$4" = "$extb_port" ]; then
        pass "the reply is from the address A dialled ($3:$4)"
    else
        fail "the reply came from $3:$4, not the $extb A dialled — a client discards that"
    fi
else
    fail "A never got an answer: the hairpin is half-working, which is what a hang looks like"
fi

section "the hairpin is counted where an operator can see it"
hp=$(natfield hairpin)
info "hairpinned packets: ${hp}"
[ "${hp:-0}" = 2 ] && pass "show nat counts both hairpinned packets, the request and the answer" \
    || fail "the request and its answer were hairpinned and the counter reads ${hp:-0}, want 2"
expect_show "the hairpin count is in show nat" "$SOCK" "hairpinned" -- show nat

section "return traffic is credited to the rule that owns the flow"
# The discriminating case: a subscriber behind the SECOND rule has a round trip
# with the internet. A pool rule has no external address of its own, so matching
# return traffic on the external address matched nothing and fell back to rule
# index 0 — every downstream packet on the box credited to whichever rule sorts
# first, however many subscriber populations are configured.
a0=$(rulehits rule-a); b0=$(rulehits rule-b); i0=$(rulehits rule-idle)
# Capture at the WAN host: this is where we assert what B looks like ON THE WIRE
# to the internet, not just what the session table recorded.
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port 9998" "$CAP"
innns $T-wan python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("203.0.113.2", 9998)); s.settimeout(6)
try:
    data, peer = s.recvfrom(2048); s.sendto(b"echo", peer)
except Exception:
    pass
' >/dev/null 2>&1 &
echo_srv=$!
sleep 0.5
innns $T-subs python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("100.64.1.11", 6100)); s.settimeout(5)
s.sendto(b"q", ("203.0.113.2", 9998))
try:
    print("B-GOT", s.recvfrom(2048)[0].decode())
except Exception as e:
    print("B-TIMEOUT", e)
' >"$RUNDIR/wan.out" 2>&1
wait $echo_srv 2>/dev/null || true
sleep 0.2; stop_capture
info "B <-> internet: $(cat "$RUNDIR/wan.out" 2>/dev/null)"
grep -q B-GOT "$RUNDIR/wan.out" 2>/dev/null && pass "subscriber B completed a round trip with the internet" \
    || fail "subscriber B's round trip with the internet did not complete"
pcap_has  "the internet sees B behind its pool address ${extb_addr}" "$CAP" \
    "${extb_addr//./\\.}\.[0-9]+ > 203\.0\.113\.2\.9998"
pcap_lacks "B's private address (100.64.1.11) never reaches the wire" "$CAP" "100\.64\.1\.11\."

a=$(rulehits rule-a); b=$(rulehits rule-b); idle=$(rulehits rule-idle)
da=$((a - a0)); db=$((b - b0)); didle=$((idle - i0))
info "that round trip added: rule-a ${da}, rule-b ${db}, rule-idle ${didle} packets"
[ "${db:-0}" -ge 2 ] && pass "both directions of B's flow are credited to rule-b" \
    || fail "rule-b was credited ${db} packets for a two-packet round trip: the return half went elsewhere"
[ "${da:-0}" = "0" ] && pass "rule-a was not credited for a flow that is not its own" \
    || fail "rule-a absorbed ${da} packets belonging to rule-b"
[ "${didle:-0}" = "0" ] && pass "a rule with no subscribers behind it reports no traffic" \
    || fail "rule-idle has no subscribers and was credited ${didle} packets"
[ "${a:-0}" -ge 1 ] && pass "rule-a is still credited for subscriber A" || fail "rule-a got no packets at all"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
