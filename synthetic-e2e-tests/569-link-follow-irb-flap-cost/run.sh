#!/usr/bin/env bash
# 569 - What a member's flap costs a busy irb unit: the unit cannot tell which
# member a neighbor was learned through, so a loss of any member forgets every
# neighbor of the unit (engine/operirb.go). This lab measures that cost.
#
#   [client 10.9.0.2] -- e569c 10.9.0.1/24
#                        Teraplane  bd1: e569a, e569b, e569e; irb.10 10.66.0.1/24
#   [h1 10.66.0.10-.209] -- e569a  [h2 10.66.0.3] -- e569b  [h3 10.66.0.4] -- e569e
#   [B 10.0.1.2] -- e569d 10.0.1.1/24
#
# The client sends UDP to each of h1's 200 addresses, 10 a second each (2000
# pps through the irb), and a control flow of 200 pps to B (a routed port,
# not through the irb). h2's link goes down and up FLAPS times. h1's member
# never changes. For each flap the lab reports the datagrams to h1 lost, how
# long each destination took to be resolved again, the ARP requests the
# router sent, and the longest gap in the control flow (a worker that paused
# for the cleanup would show there).
#
# Measured on veth (Dec 2026, 5 flaps): 200 ARP requests per flap (one per
# neighbor, none repeated), all within about 2 ms of each other since the
# client sends to the 200 back to back; every neighbor answered again 2 ms
# after the first request; no datagram lost (the packet that has a neighbor
# asked for waits for the answer); their delay up to 1.3 ms against 0.1 ms
# with no flap; the control flow's longest gap about 10 ms.
#
# It holds that: nothing is lost with no flap; every flap re-resolves the
# unit's neighbors (most of the 200 are asked for again) within RELEARN_MS;
# the control flow loses nothing and has no gap past CTL_GAP_MS; the unit
# stays routed throughout.
source "$(dirname "$0")/../lib/common.sh"
HERE="$(cd "$(dirname "$0")" && pwd)"
T=e569
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-4}
FLAPS=${FLAPS:-5}
N=200
PPS=10
RELEARN_MS=${RELEARN_MS:-3000}
CTL_GAP_MS=${CTL_GAP_MS:-250}

section "Topology"
nsadd $T-c; nsadd $T-h1; nsadd $T-h2; nsadd $T-h3; nsadd $T-b
vlink ${T}c $T-c eth0; vlink ${T}a $T-h1 eth0; vlink ${T}b $T-h2 eth0; vlink ${T}e $T-h3 eth0; vlink ${T}d $T-b eth0
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
DSTS=()
for i in $(seq 10 $((N + 9))); do
	innns $T-h1 ip addr add 10.66.0.$i/24 dev eth0
	DSTS+=(10.66.0.$i)
done
innns $T-h1 ip route add default via 10.66.0.1
innns $T-h2 ip addr add 10.66.0.3/24 dev eth0
innns $T-h2 ip route add default via 10.66.0.1
innns $T-h3 ip addr add 10.66.0.4/24 dev eth0
innns $T-h3 ip route add default via 10.66.0.1
innns $T-b ip addr add 10.0.1.2/24 dev eth0
innns $T-b ip route add 10.9.0.0/24 via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    ${T}a { driver afpacket; bridge-domain bd1; }
    ${T}b { driver afpacket; bridge-domain bd1; }
    ${T}e { driver afpacket; bridge-domain bd1; }
    ${T}d { driver afpacket; address 10.0.1.1/24; }
    irb { unit 10 { address 10.66.0.1/24; } }
}
bridge-domains {
    bd1 { l3-interface irb.10; }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
irb_routed() { rc "$SOCK" show interfaces irb.10 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -q "routing: eligible"; }
expect_eventually "irb.10 is routed" $LINK_BOUND_S irb_routed
expect_ping "the client reaches h1 across the irb" $T-c 10.66.0.10
expect_ping "the client reaches B" $T-c 10.0.1.2

section "Traffic, and $FLAPS flaps of h2"
# Started with ip netns exec itself, which execs them: $! is theirs to stop.
ip netns exec $T-h1 python3 "$HERE/flow.py" sink "$RUNDIR/recv" 9000 & SINK1=$!
ip netns exec $T-b python3 "$HERE/flow.py" sink "$RUNDIR/crecv" 9001 & SINK2=$!
ip netns exec $T-h1 tcpdump -l -tt -n -i eth0 arp >"$RUNDIR/arp.txt" 2>/dev/null & ARP=$!
sleep 1
SECS=$((12 + FLAPS * 6 + 4))
innns $T-c python3 "$HERE/flow.py" send "$RUNDIR/sent" $SECS $PPS 9000 "${DSTS[@]}" & SEND1=$!
innns $T-c python3 "$HERE/flow.py" send "$RUNDIR/csent" $SECS 200 9001 10.0.1.2 & SEND2=$!
# Warm: every address resolved, then a quiet window the analysis measures.
sleep 12
: >"$RUNDIR/flaps"
routed_all=1
for i in $(seq 1 "$FLAPS"); do
	date +%s.%N >>"$RUNDIR/flaps"
	innns $T-h2 ip link set eth0 down
	sleep 1
	innns $T-h2 ip link set eth0 up
	irb_routed || routed_all=0
	sleep 5
done
wait $SEND1 $SEND2
sleep 1
kill $SINK1 $SINK2 $ARP 2>/dev/null
wait $SINK1 $SINK2 $ARP 2>/dev/null
[ "$routed_all" = 1 ] && pass "irb.10 stayed routed through every flap" || fail "irb.10 was not routed after a flap"

section "Cost per flap"
python3 "$HERE/analyze.py" "$RUNDIR/sent" "$RUNDIR/recv" "$RUNDIR/csent" "$RUNDIR/crecv" "$RUNDIR/arp.txt" "$RUNDIR/flaps" $PPS >"$RUNDIR/cost"
while read -r k v; do info "$k $v"; done <"$RUNDIR/cost"
grep -q '^ctl_lost ' "$RUNDIR/cost" || { fail "no measurement: the analysis did not run"; finish; exit 1; }
val() { awk -v k="$1" '$1 == k {print $2}' "$RUNDIR/cost"; }
[ "$(val quiet_lost)" = 0 ] && pass "no flap: nothing lost" || fail "no flap: $(val quiet_lost) lost"
[ "$(val ctl_lost)" = 0 ] && pass "the control flow lost nothing" || fail "the control flow lost $(val ctl_lost)"
[ "$(val ctl_max_gap_ms)" -lt "$CTL_GAP_MS" ] && pass "the control flow's longest gap $(val ctl_max_gap_ms)ms (< ${CTL_GAP_MS}ms): no worker paused" ||
	fail "the control flow's longest gap $(val ctl_max_gap_ms)ms"
for i in $(seq 1 "$FLAPS"); do
	a=$(val flap${i}_arp) m=$(val flap${i}_relearn_max_ms) r=$(val flap${i}_relearn_ms)
	[ "$a" -ge $((N * 3 / 4)) ] && pass "flap $i: the unit's neighbors were asked for again ($a ARP requests)" ||
		fail "flap $i: $a ARP requests, want most of the $N: the cleanup did not happen"
	[ "$m" -lt "$RELEARN_MS" ] && pass "flap $i: every destination back within ${m}ms of the flap" || fail "flap $i: a destination back only after ${m}ms"
	[ "$r" -ge 0 ] && [ "$r" -lt "$RELEARN_MS" ] && pass "flap $i: every neighbor answered again within ${r}ms" || fail "flap $i: neighbors answered again in ${r}ms"
done

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"
fi
finish
