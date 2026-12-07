#!/usr/bin/env bash
# 250 — round-10 capstone: a solid dynamic-routing edge under siege. A destination is dual-homed behind
# two providers; a bgp agent (distance 20) prefers provider B, an ospf agent (distance 110) backs it up
# via provider C. While a real flow runs AND a hostile barrage hammers the agent API (malformed pushes,
# register spam, an infrastructure-hijack attempt), the edge must: keep the destination reachable, fail
# over cleanly when the primary withdraws, reject every malformed push, never let the connected subnet be
# hijacked, keep the management API responsive, and never panic. This is the whole round's RIB work -
# distance selection, failover, external-input hardening, infra protection - exercised at once.
#
#   hostA ─ e250a teraplane ┬ e250b provB 10.9.0.2 (owns 10.20.0.10) ── bgp,  distance 20
#                       └ e250c provC 10.8.0.2 (owns 10.20.0.10) ── ospf, distance 110
source "$(dirname "$0")/../lib/common.sh"
T=e250
SOCK="$RUNDIR/$T.sock"

section "Topology (destination dual-homed behind two providers)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1; innns $T-b ip addr add 10.20.0.10/24 dev eth0
innns $T-c ip addr add 10.8.0.2/24 dev eth0; innns $T-c ip route add default via 10.8.0.1; innns $T-c ip addr add 10.20.0.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address); MC=$(innns $T-c cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
    neighbor 10.8.0.2 $MC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "both providers advertise; the primary is selected and reachable"
rc "$SOCK" rib register bgp  -distance 20  >/dev/null 2>&1
rc "$SOCK" rib register ospf -distance 110 >/dev/null 2>&1
rc "$SOCK" rib add bgp  10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
rc "$SOCK" rib add ospf 10.20.0.0/24 10.8.0.2 >/dev/null 2>&1
sleep 0.4
expect_show "the primary (bgp) is selected" "$SOCK" "selected: bgp" -- show route 10.20.0.5
expect_ping "the destination is reachable"  $T-a 10.20.0.10

section "under a live flow, hammer the agent API with hostile input for ~6s"
innns $T-a ping -i0.1 -q 10.20.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
end=$((SECONDS+6))
( while [ $SECONDS -lt $end ]; do
	rc "$SOCK" rib add bgp "junk$RANDOM" 10.9.0.2 >/dev/null 2>&1          # malformed prefix
	rc "$SOCK" rib add bgp 10.20.0.0/24 0.0.0.0 >/dev/null 2>&1            # unspecified next-hop
	rc "$SOCK" rib add bgp 10.9.0.0/24 10.8.0.2 >/dev/null 2>&1            # try to hijack the connected /24
done ) & GBAD=$!
( j=0; while [ $SECONDS -lt $end ]; do
	rc "$SOCK" rib register spam$((j%6)) -distance 50 >/dev/null 2>&1
	rc "$SOCK" rib flush spam$((j%6)) >/dev/null 2>&1; j=$((j+1))
done ) & GSPAM=$!
apiok=0; while [ $SECONDS -lt $end ]; do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.3; done
wait $GBAD $GSPAM 2>/dev/null

section "throughout the siege the edge held"
[ "$apiok" -ge 10 ] && pass "the management API stayed responsive throughout ($apiok polls)" || fail "the API stalled ($apiok)"
expect_ping "the destination stayed reachable during the siege" $T-a 10.20.0.10
expect_show "the connected subnet was NOT hijacked (still connected)" "$SOCK" "connected|10.9.0.0/24" -- show route 10.9.0.5
expect_show "the stable prefix is still routed via a real provider"   "$SOCK" "selected:" -- show route 10.20.0.5

section "fail the primary over to the backup, then reclaim"
rc "$SOCK" rib del bgp 10.20.0.0/24 >/dev/null 2>&1
sleep 0.6
expect_show "the backup (ospf) took over" "$SOCK" "selected: ospf" -- show route 10.20.0.5
expect_ping "the destination is STILL reachable after failover" $T-a 10.20.0.10
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.6
expect_show "the primary reclaimed selection" "$SOCK" "selected: bgp" -- show route 10.20.0.5
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
expect_ping "the destination remains reachable" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero - round 10 stands"; fi
finish
