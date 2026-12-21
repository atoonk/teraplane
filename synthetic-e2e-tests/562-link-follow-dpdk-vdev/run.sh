#!/usr/bin/env bash
# 562 - A dpdk port follows the link of the device under it, which is what
# packetio says it is and not what the interface is called: dv0 is a
# net_af_packet vdev whose iface= is the veth e562v, a name the configuration
# never gives an interface.
#
#   [client 10.9.0.2] -- e562c (afpacket) 10.9.0.1/24
#        Teraplane  dv0 (dpdk, iface=e562v) 10.0.0.1/24 -- eth0 [peer p: 10.0.0.2
#                   e562b (afpacket)        10.0.1.1/24 -- eth1          10.0.1.2]
#
#   203.0.113.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }   floating: dv0, then e562b
#
# The peer's eth0 set down takes the carrier of e562v. Within LINK_BOUND_S, and
# with no commit, the floating route moves to 10.0.1.2, a ping to it arrives on
# the peer's eth1, and the connected 10.0.0.0/24 leaves the table. The peer's
# eth0 up again brings both back, after the up hold. The API's dpdkLinkUp
# follows it (it is the link now, not as it was at open), and each change is
# one event on `teractl events`.
#
# Needs a binary built with the dpdk tag (E2E_TAGS=dpdk); without one this lab
# SKIPs (77).
source "$(dirname "$0")/../lib/common.sh"
T=e562
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-3}
F4=203.0.113.0/24 IN4=203.0.113.1

if ! "$TERAPLANE" -drivers 2>/dev/null | grep -qx dpdk; then
	echo "SKIP: teraplane was built without the dpdk driver (make build DPDK=1 / E2E_TAGS=dpdk)"
	exit "$E2E_SKIP"
fi

section "Topology (dv0 is a vdev over e562v, a veth no interface is named after)"
nsadd $T-c; nsadd $T-p
vlink ${T}c $T-c eth0; vlink ${T}v $T-p eth0; vlink ${T}b $T-p eth1
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
innns $T-p ip addr add $IN4/32 dev lo
# Answers leave by eth1 whichever link a ping came in on: what is counted is
# the link Teraplane forwards on.
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1
for d in eth0 eth1; do
	innns $T-p tc qdisc add dev $d ingress
	innns $T-p tc filter add dev $d ingress protocol ip u32 match ip protocol 1 0xff action ok
done
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; dpdk { hugepages off; memory 256; } }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    dv0   { driver dpdk; dpdk { device "net_af_packet0,iface=${T}v"; } address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main {
        route $F4 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
    }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" events >"$RUNDIR/events.log" 2>&1 &
_PIDS+=("$!")
# events_are <ups> <downs>: dv0's link events so far, counted
events_are() { [ "$(grep -cF 'dv0 (dpdk): up' "$RUNDIR/events.log")" = "$1" ] && [ "$(grep -cF 'dv0 (dpdk): down' "$RUNDIR/events.log")" = "$2" ]; }
# dpdk_link_is <True|False>: GET /v1/state/interfaces/dv0 says dpdkLinkUp so (absent is False)
dpdk_link_is() { [ "$(api "$SOCK" http://x/v1/state/interfaces/dv0 | python3 -c "import sys,json; print(bool(json.load(sys.stdin)['result'].get('dpdkLinkUp')))" 2>/dev/null)" = "$1" ]; }
# dpdk_link_down: the same answer says dv0 is down and not unknown: link "down",
# dpdkLinkUp false and dpdkLinkUnknown not true. An unknown link is not down.
dpdk_link_down() { [ "$(api "$SOCK" http://x/v1/state/interfaces/dv0 | python3 -c "import sys,json; r=json.load(sys.stdin)['result']; print(r.get('link') == 'down' and not r.get('dpdkLinkUp') and r.get('dpdkLinkUnknown') is not True)" 2>/dev/null)" = True ]; }
grep -q 'dpdk via packetio.*interface=dv0.*driver=net_af_packet' "$LASTLOG" && pass "dv0 opened as a net_af_packet vdev" || fail "dv0 did not open as a net_af_packet vdev"
[ -e /sys/class/net/dv0 ] && fail "a netdev named dv0 exists: the lab would not prove the source is found by what is under the port" || pass "no netdev is named dv0"

routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes >/dev/null && [ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
icmp_on() { innns $T-p tc -s filter show dev "$1" ingress | awk 'index($0, "protocol ip ") { f = 1 } f && /Sent/ { print $4; exit }' | grep . || echo 0; }
# arrive <eth0|eth1> <what>: pings to IN4 are answered, and came in on that link only
arrive() {
	local on=$1 what=$2 b0 b1 a0 a1 ok=0
	b0=$(icmp_on eth0); b1=$(icmp_on eth1)
	for _ in 1 2 3; do innns $T-c ping -c1 -W1 $IN4 >/dev/null 2>&1 && { ok=1; break; }; done
	a0=$(($(icmp_on eth0) - b0)); a1=$(($(icmp_on eth1) - b1))
	[ "$ok" = 1 ] && pass "$what: $IN4 answers" || fail "$what: $IN4 does not answer"
	case "$on" in
	eth0) [ "$a0" -ge 1 ] && [ "$a1" -eq 0 ] && pass "$what: by eth0 ($a0; $a1 by eth1)" || fail "$what: $a0 by eth0, $a1 by eth1, want eth0 only" ;;
	eth1) [ "$a1" -ge 1 ] && [ "$a0" -eq 0 ] && pass "$what: by eth1 ($a1; $a0 by eth0)" || fail "$what: $a0 by eth0, $a1 by eth1, want eth1 only" ;;
	esac
}

section "the link up"
expect_eventually "the FIB has $F4 via 10.0.0.2 (dv0)" $LINK_BOUND_S fib_via $F4 10.0.0.2
expect_eventually "the FIB has the connected 10.0.0.0/24" $LINK_BOUND_S fib_has 10.0.0.0/24
arrive eth0 "up"
expect_eventually "the API: dv0's dpdkLinkUp is true" 3 dpdk_link_is True

section "e562v loses its carrier (the peer's eth0 down): no commit"
innns $T-p ip link set eth0 down
expect_eventually "the floating $F4 moved to 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
expect_eventually "the connected 10.0.0.0/24 left the table" $LINK_BOUND_S fib_lacks 10.0.0.0/24
arrive eth1 "down"
st=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c '
import json,sys
for i in json.load(sys.stdin):
    if i["name"] == "dv0":
        print(i.get("eligible"), i.get("operReason",""))
' 2>/dev/null)
[ "$st" = "False carrier" ] && pass "show interfaces: dv0 not eligible, for no carrier" || fail "show interfaces: dv0 is '$st', want not eligible for no carrier"
expect_eventually "the API: dv0's dpdkLinkUp is false, live" 3 dpdk_link_is False
expect_eventually "the API: dv0's link is down, not unknown, in one answer" 3 dpdk_link_down
expect_eventually "teractl events: dv0 (dpdk): down" 3 events_are 0 1

section "e562v's carrier back: everything returns after the hold"
innns $T-p ip link set eth0 up
expect_eventually "the FIB has $F4 via 10.0.0.2 again" $LINK_BOUND_S fib_via $F4 10.0.0.2
expect_eventually "the connected 10.0.0.0/24 is back" $LINK_BOUND_S fib_has 10.0.0.0/24
arrive eth0 "back"
expect_eventually "the API: dv0's dpdkLinkUp is true again" 3 dpdk_link_is True
expect_eventually "teractl events: dv0 (dpdk): up" 3 events_are 1 1
sleep 2
events_are 1 1 && pass "teractl events: one event per change of dv0's link" ||
	fail "teractl events: dv0's link events are $(grep -F 'dv0 (dpdk)' "$RUNDIR/events.log" | tr '\n' '|'), want down, up once each"

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
