#!/usr/bin/env bash
# 563 - A memif port's link is its peer: down until a peer has connected, up
# (after the up hold) while one is, down at once when it goes.
#
#        Teraplane  m0 (memif master) 10.2.0.1/24 -- [memif slave: teractl traffic gen]
#                   e563b (afpacket)  10.0.1.1/24 -- eth1 [peer p: 10.0.1.2]
#
#   203.0.113.0/24 { next-hop 10.2.0.2; next-hop 10.0.1.2 distance 30; }   floating: m0, then e563b
#
#   1. boot with no peer: the connected 10.2.0.0/24 is not in the table and the
#      floating route is through 10.0.1.2;
#   2. a slave connects: within LINK_BOUND_S both move to m0;
#   3. the slave goes: within LINK_BOUND_S both are back as at boot, with no
#      commit;
#   4. a slave connects again: back on m0.
# Each change of m0's link is one event on `teractl events`, published by the
# runner alone (no second copy from the rate sampler). A virtual router on
# e563b tracks m0 (`track m0 decrement 50`): its priority is 150 while m0 has
# no peer and 200 while it has one.
source "$(dirname "$0")/../lib/common.sh"
T=e563
SOCK="$RUNDIR/$T.sock"
MSOCK="$RUNDIR/m0.sock"
MMAC=02:63:00:00:00:01
LINK_BOUND_S=${LINK_BOUND_S:-3}
F4=203.0.113.0/24

section "Topology"
nsadd $T-p
vlink ${T}b $T-p eth1
innns $T-p ip addr add 10.0.1.2/24 dev eth1
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    m0    { driver memif; memif { socket $MSOCK; id 0; role master; mode ethernet; } mac $MMAC; address 10.2.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; vrrp 7 { address 10.0.1.254; priority 200; track m0 decrement 50; } }
}
routing {
    table main {
        route $F4 { next-hop 10.2.0.2; next-hop 10.0.1.2 distance 30; }
    }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" events >"$RUNDIR/events.log" 2>&1 &
_PIDS+=("$!")
# prio_is <n>: the virtual router on e563b advertises priority n
prio_is() { [ "$(api "$SOCK" http://x/v1/state/vrrp | python3 -c "import sys,json; print(json.load(sys.stdin)['result']['routers'][0]['priority'])" 2>/dev/null)" = "$1" ]; }
# events_are <ups> <downs>: m0's link events so far, counted
events_are() { [ "$(grep -cF 'm0 (memif): up' "$RUNDIR/events.log")" = "$1" ] && [ "$(grep -cF 'm0 (memif): down' "$RUNDIR/events.log")" = "$2" ]; }

routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes >/dev/null && [ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
m0_is() { # <True|False> <reason>: show interfaces -json says so of m0
	local got
	got=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c '
import json,sys
for i in json.load(sys.stdin):
    if i["name"] == "m0":
        print(i.get("eligible"), i.get("operReason",""))
' 2>/dev/null)
	[ "$got" = "$1 $2" ]
}
# peer <seconds>: a memif slave connected for that long, in the background
peer() {
	"$TERACTL" traffic gen m0 -backend memif -socket "$MSOCK" -id 0 \
		-dst-mac "$MMAC" -dst-ip 10.2.0.9 -src-ip 10.2.0.100 -dport 4000 \
		-pps 50 -duration "${1}s" >>"$RUNDIR/gen.log" 2>&1 &
	PEER=$!
}

section "boot with no peer"
expect_eventually "the floating $F4 is through 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
fib_lacks 10.2.0.0/24 && pass "the connected 10.2.0.0/24 is not in the table" || fail "the connected 10.2.0.0/24 is in the table with no peer"
m0_is False disconnected && pass "show interfaces: m0 not eligible, disconnected" || fail "show interfaces: m0 is not 'False disconnected'"
expect_eventually "vrrp 7 tracks m0 with no peer: priority 150" 3 prio_is 150

section "a peer connects"
peer 8
expect_eventually "the floating $F4 moved to 10.2.0.2 (m0)" $LINK_BOUND_S fib_via $F4 10.2.0.2
expect_eventually "the connected 10.2.0.0/24 is in the table" $LINK_BOUND_S fib_has 10.2.0.0/24
m0_is True "" && pass "show interfaces: m0 eligible" || fail "show interfaces: m0 is not eligible with a peer"
expect_eventually "teractl events: m0 (memif): up" 3 events_are 1 0
expect_eventually "vrrp 7 with m0's peer connected: priority 200" 3 prio_is 200

section "the peer goes: no commit"
wait "$PEER" && pass "the memif slave ran and left cleanly" || fail "the memif slave failed (see gen.log)"
expect_eventually "the floating $F4 is back through 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
expect_eventually "the connected 10.2.0.0/24 left the table" $LINK_BOUND_S fib_lacks 10.2.0.0/24
m0_is False disconnected && pass "show interfaces: m0 not eligible, disconnected" || fail "show interfaces: m0 is not 'False disconnected' after the peer left"
expect_eventually "teractl events: m0 (memif): down" 3 events_are 1 1
expect_eventually "vrrp 7 with m0's peer gone: priority 150 again" 3 prio_is 150

section "a peer connects again"
peer 6
expect_eventually "the floating $F4 is through 10.2.0.2 again" $LINK_BOUND_S fib_via $F4 10.2.0.2
expect_eventually "the connected 10.2.0.0/24 is back" $LINK_BOUND_S fib_has 10.2.0.0/24
expect_eventually "teractl events: m0 (memif): up again" 3 events_are 2 1
wait "$PEER"
expect_eventually "teractl events: m0 (memif): down again" 3 events_are 2 2
sleep 2
events_are 2 2 && pass "teractl events: one event per change of m0's link, $(grep -c 'm0 (memif)' "$RUNDIR/events.log") in all" ||
	fail "teractl events: m0's link events are $(grep -F 'm0 (memif)' "$RUNDIR/events.log" | tr '\n' '|'), want up, down, up, down once each"

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
