#!/usr/bin/env bash
# 473: `filtering address-dependent` holds between two subscribers of one router.
#
# A packet from one subscriber to another subscriber's public address is turned
# back in (hairpinned). To the subscriber it is addressed to, that is an inbound
# packet from the sender's public address, and the filter has to treat it as it
# treats one from the internet: delivered only if that subscriber has itself
# sent to the sender. It used to be delivered always.
#
#   sub-a 100.64.0.10 ┐                                          ┌ wan 203.0.113.2/30
#   sub-b 100.64.1.11 ┴─ e473i (nat inside) teraplane e473w (nat outside, 203.0.113.1/30)
#                        pool 198.51.100.64/29, routed to the router
#
# The last section is the control: the same packet from a socket nobody has
# talked to is delivered once the rules go back to the default filtering.
source "$(dirname "$0")/../lib/common.sh"
T=e473
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

extfor() { # inside address, inside port: the external addr:port of that socket
    rc "$SOCK" -json show nat sessions -inside "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
for s in (d.get("sessions") or []):
    if s.get("external") and str(s.get("inside", "")).endswith(":" + sys.argv[1]):
        print(s["external"]); break
' "$2" 2>/dev/null
}
filtered() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="filtered" {v=$3} END{print v+0}'; }
natfield() {
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c "
import json, sys
try:
    print(json.load(sys.stdin).get('$1', 0))
except Exception:
    print(0)
" 2>/dev/null || echo 0
}
# listen <bind ip> <port> <seconds> <outfile>: print every datagram that arrives
listen() {
    innns $T-subs python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2]))); s.settimeout(float(sys.argv[3]))
try:
    while True:
        d, a = s.recvfrom(2048); print("RX", a[0], a[1], d.decode(), flush=True)
except socket.timeout:
    pass
' "$1" "$2" "$3" >"$4" 2>&1 &
    LISTEN_PID=$!
}
# send <bind ip> <port> <dst ip> <dst port> <count> <text>
send() {
    innns $T-subs python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
for i in range(int(sys.argv[5])):
    s.sendto(sys.argv[6].encode(), (sys.argv[3], int(sys.argv[4]))); time.sleep(0.1)
' "$@" >/dev/null 2>&1
}
conf() { # extra statement inside each cgnat rule
    cat <<EOF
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
    cgnat rule-a { from 100.64.0.0/24; pool public; $1 }
    cgnat rule-b { from 100.64.1.0/24; pool public; $1 }
    timeouts { udp 300; }
}
routing { table main { } }
EOF
}

section "Topology (two subscribers behind one pool, address-dependent filtering)"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
innns $T-subs ip addr add 100.64.0.10/24 dev eth0
innns $T-subs ip addr add 100.64.1.11/24 dev eth0
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

conf "filtering address-dependent;" >"$RUNDIR/teraplane.conf"
conf "" >"$RUNDIR/teraplane-eif.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-subs ping -c1 -W1 100.64.0.1 >/dev/null 2>&1
innns $T-subs ping -c1 -W1 100.64.1.1 >/dev/null 2>&1
expect_show "the rules run address-dependent filtering" "$SOCK" "filtering address-dependent" -- show config

section "both subscribers acquire a public mapping"
send 100.64.0.10 7000 203.0.113.2 9999 1 hello
send 100.64.1.11 6000 203.0.113.2 9999 1 hello
sleep 0.5
exta=$(extfor 100.64.0.10 7000); extb=$(extfor 100.64.1.11 6000)
if [ -n "$exta" ] && [ -n "$extb" ]; then
    pass "A's socket is $exta, B's socket is $extb"
else
    fail "no mapping (A '$exta', B '$extb')"; finish; exit 1
fi
a_addr=${exta%:*}; a_port=${exta##*:}; b_addr=${extb%:*}; b_port=${extb##*:}

section "a subscriber B has never contacted does not reach it"
f0=$(filtered); h0=$(natfield hairpin)
listen 100.64.1.11 6000 2.5 "$RUNDIR/b1.out"
sleep 0.5
send 100.64.0.10 7000 "$b_addr" "$b_port" 3 from-a
wait $LISTEN_PID 2>/dev/null || true
info "B received: $(tr '\n' ';' <"$RUNDIR/b1.out")"
if grep -q "^RX" "$RUNDIR/b1.out"; then
    fail "B received a packet from a subscriber it never sent to"
else
    pass "B received nothing"
fi
f1=$(filtered); h1=$(natfield hairpin)
[ $((f1 - f0)) = 3 ] && pass "the three packets are counted as filtered" \
    || fail "filtered went up by $((f1 - f0)), want 3"
[ $((h1 - h0)) = 0 ] && pass "none is counted as hairpinned" \
    || fail "hairpinned went up by $((h1 - h0)) for packets that were refused"

section "each sends to the other's public address: both get through"
# What two hosts behind two such NATs do. A has sent to B above; B's packet to
# A's public address is therefore admitted, and after it A's are as well.
listen 100.64.0.10 7000 3 "$RUNDIR/a2.out"; la=$LISTEN_PID
listen 100.64.1.11 6000 3 "$RUNDIR/b2.out"; lb=$LISTEN_PID
sleep 0.5
send 100.64.1.11 6000 "$a_addr" "$a_port" 2 from-b
send 100.64.0.10 7000 "$b_addr" "$b_port" 2 from-a
wait $la 2>/dev/null || true; wait $lb 2>/dev/null || true
info "A received: $(tr '\n' ';' <"$RUNDIR/a2.out")"
info "B received: $(tr '\n' ';' <"$RUNDIR/b2.out")"
[ "$(grep -c "^RX $b_addr $b_port from-b" "$RUNDIR/a2.out")" = 2 ] \
    && pass "A received B's packets, from B's public address $extb" \
    || fail "A did not receive B's two packets from $extb"
[ "$(grep -c "^RX $a_addr $a_port from-a" "$RUNDIR/b2.out")" = 2 ] \
    && pass "B received A's packets, from A's public address $exta" \
    || fail "B did not receive A's two packets from $exta"
f2=$(filtered); h2=$(natfield hairpin)
[ $((f2 - f1)) = 0 ] && pass "nothing more was filtered" || fail "filtered went up by $((f2 - f1))"
[ $((h2 - h1)) = 4 ] && pass "the four packets are counted as hairpinned" \
    || fail "hairpinned went up by $((h2 - h1)), want 4"

section "another socket of A is still a stranger"
listen 100.64.1.11 6000 2 "$RUNDIR/b3.out"
sleep 0.5
send 100.64.0.10 7001 "$b_addr" "$b_port" 2 other-socket
wait $LISTEN_PID 2>/dev/null || true
grep -q "^RX" "$RUNDIR/b3.out" && fail "B received: $(tr '\n' ';' <"$RUNDIR/b3.out")" \
    || pass "B received nothing from A's port 7001"
f3=$(filtered)
[ $((f3 - f2)) = 2 ] && pass "both packets are counted as filtered" || fail "filtered went up by $((f3 - f2)), want 2"

section "control: with the default filtering the same packet is delivered"
rc "$SOCK" config load "$RUNDIR/teraplane-eif.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "endpoint-independent" 2>&1) && pass "the filtering change commits" || fail "commit: $out"
sleep 1
listen 100.64.1.11 6000 2 "$RUNDIR/b4.out"
sleep 0.5
send 100.64.0.10 7002 "$b_addr" "$b_port" 2 control
wait $LISTEN_PID 2>/dev/null || true
info "B received: $(tr '\n' ';' <"$RUNDIR/b4.out")"
[ "$(grep -c "^RX $a_addr [0-9]* control" "$RUNDIR/b4.out")" = 2 ] \
    && pass "a socket B never sent to reaches it" || fail "the control packets were not delivered"
f4=$(filtered)
[ $((f4 - f3)) = 0 ] && pass "nothing was filtered" || fail "filtered went up by $((f4 - f3))"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
