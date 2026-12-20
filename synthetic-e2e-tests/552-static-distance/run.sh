#!/usr/bin/env bash
# 552 - A static route's next-hop with a worse distance takes over when BFD
# takes the better one away, and gives back, against FRR bfdd.
#
#   [client 10.9.0.2] -- e552c 10.9.0.1/24  Teraplane  e552a 10.0.0.1/24 -- eth0 10.0.0.2/24 [peer: FRR zebra + bfdd,
#                                                      e552b 10.0.1.1/24 -- eth1 10.0.1.2/24        lo 198.51.100.1]
#   route 198.51.100.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 10; bfd; }
#
# What it holds Teraplane to:
#   - both sessions Up: only 10.0.0.2 is installed, the static candidate is at
#     distance 1, and the client's pings reach the peer on eth0, none on eth1;
#   - 100% loss on the peer's eth0 (netem): the session to 10.0.0.2 goes down
#     and the route moves to 10.0.1.2, at distance 10; the pings go on, on
#     eth1 only;
#   - the loss lifted: the route is back on 10.0.0.2 at distance 1, the pings
#     on eth0 only;
#   - both links cut: the route is withdrawn.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-150}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/bfd.sh"
T=e552
SOCK="$RUNDIR/$T.sock"
A=10.0.0.2
B=10.0.1.2
P=198.51.100.0/24
DST=198.51.100.1

section "Topology"
nsadd $T-c
nsadd $T-p
vlink ${T}c $T-c eth0
vlink ${T}a $T-p eth0
vlink ${T}b $T-p eth1
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
innns $T-p ip addr add $A/24 dev eth0
innns $T-p ip addr add $B/24 dev eth1
innns $T-p ip addr add $DST/32 dev lo
# The answers leave by eth1 whatever link the pings came in on: the cut is on
# eth0's way out, and which link Teraplane forwards on is what is counted.
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1
for d in eth0 eth1; do # a counter of the pings that come in on each link
	innns $T-p tc qdisc add dev $d ingress
	innns $T-p tc filter add dev $d ingress protocol ip u32 match ip protocol 1 0xff match ip dst $DST/32 action ok
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main {
        route $P { next-hop $A; next-hop $B distance 10; bfd; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# fib_via <next-hop>: the route is installed with that next-hop and not the other
fib_via() {
	local o other=$A; [ "$1" = $A ] && other=$B
	o=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^${P//./\\.} ") || return 1
	grep -F "$1" <<<"$o" >/dev/null && ! grep -F "$other" <<<"$o" >/dev/null
}
fib_lacks() { local o; o=$(rc "$SOCK" show routes 2>/dev/null) || return 1; ! sed 's/\x1b\[[0-9;]*m//g' <<<"$o" | grep -E "^${P//./\\.} " >/dev/null; }
# rib_static: "<distance> <next-hop> <status>" of the static candidate in show rib
rib_static() {
	rc "$SOCK" -json show rib 2>/dev/null | python3 -c '
import json, sys
for e in json.load(sys.stdin) or []:
    if e["prefix"] == sys.argv[1] and e["source"] == "static":
        print(e["distance"], e.get("nextHop", ""), e["status"])' $P
}
# icmp_on <eth0|eth1>: the pings the peer has received on that link so far
icmp_on() { innns $T-p tc -s filter show dev "$1" ingress | awk '/Sent/ { print $4; f = 1; exit } END { if (!f) print 0 }'; }
# pings_on <link> <other link> "<what>": the client reaches $DST, on that link only
pings_on() {
	local on other; on=$(icmp_on "$1"); other=$(icmp_on "$2")
	expect_ping "$3: the client reaches $DST" $T-c $DST
	on=$(($(icmp_on "$1") - on)); other=$(($(icmp_on "$2") - other))
	[ "$on" -gt 0 ] && [ "$other" -eq 0 ] && pass "its pings arrive on $1 only ($on, $other on $2)" ||
		fail "pings on $1: $on, on $2: $other"
}

section "both sessions Up: the next-hop at distance 1 is the route"
frr_bfd_start $T-p /run/frr-$T "bfd
 peer 10.0.0.1 interface eth0
$BFD_TIMERS
 !
 peer 10.0.1.1 interface eth1
$BFD_TIMERS
 !
!" || { finish; exit 1; }
expect_eventually "session to $A Up" 15 bfd_is "$SOCK" $A up
expect_eventually "session to $B Up" 15 bfd_is "$SOCK" $B up
expect_eventually "$P via $A, not $B" 5 fib_via $A
# as in 546: the detection time follows once a plain packet confirms the rate
expect_eventually "detection time 900 ms to $A" 3 bfd_detect_is "$SOCK" $A 900
[ "$(rib_static)" = "1 $A active" ] && pass "show rib: static at distance 1 via $A" || fail "show rib: '$(rib_static)'"
pings_on eth0 eth1 "primary"

section "100% loss on the peer's eth0: the route moves to the next-hop at distance 10"
cut_ms $T-p eth0 bfd_is "$SOCK" $A down
expect_cut "session to $A down"
expect_eventually "$P via $B, not $A" 2 fib_via $B
[ "$(rib_static)" = "10 $B active" ] && pass "show rib: static at distance 10 via $B" || fail "show rib: '$(rib_static)'"
pings_on eth1 eth0 "backup"

section "the loss lifted: the route is back on the next-hop at distance 1"
uncut $T-p eth0
expect_eventually "session to $A Up" 15 bfd_is "$SOCK" $A up
expect_eventually "$P via $A, not $B" 5 fib_via $A
[ "$(rib_static)" = "1 $A active" ] && pass "show rib: static at distance 1 via $A" || fail "show rib: '$(rib_static)'"
pings_on eth0 eth1 "primary again"

section "both links cut: no next-hop is usable, the route is withdrawn"
expect_eventually "detection time 900 ms to $A again" 3 bfd_detect_is "$SOCK" $A 900
innns $T-p tc qdisc add dev eth0 root netem loss 100%
innns $T-p tc qdisc add dev eth1 root netem loss 100%
expect_eventually "$P is withdrawn" 3 fib_lacks

[ "$FAIL" -gt 0 ] && { bfd_dump "$SOCK"; rc "$SOCK" show rib 2>&1 | sed 's/^/    rib: /'; }
frr_stop
finish
