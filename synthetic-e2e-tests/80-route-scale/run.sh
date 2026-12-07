#!/usr/bin/env bash
# 80 — the FIB at scale. ~2000 routes are installed at once; a specific destination still
# forwards, longest-prefix-match still picks the right entry among thousands, the route
# count reflects them all, and the daemon stays responsive with zero panics. Teraplane
# advertises million-route scale; this is a smoke test of correctness under a large table.
#
#   hostA 10.0.0.10 ─ e80a teraplane e80b ─ hostB 10.9.0.2 (owns 10.100.5.10)
source "$(dirname "$0")/../lib/common.sh"
T=e80
SOCK="$RUNDIR/$T.sock"

section "Topology + a config carrying ~2048 routes"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.100.5.10/32 dev eth0     # a dst inside one of the bulk routes
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
# generate 8*256 = 2048 /24 routes (10.100.0.0/24 .. 10.107.255.0/24) via one next-hop,
# plus a MORE-SPECIFIC /32 to prove LPM still selects it among the crowd.
{
	echo "system { hostname $T; }"
	echo "interfaces { ${T}a { driver afpacket; address 10.0.0.1/24; } ${T}b { driver afpacket; address 10.9.0.1/24; } }"
	echo "routing { table main {"
	for a in 100 101 102 103 104 105 106 107; do
		for b in $(seq 0 255); do echo "    route 10.$a.$b.0/24 { next-hop 10.9.0.2; }"; done
	done
	echo "    route 10.100.5.42/32 { next-hop 10.9.0.2; }"   # the LPM needle
	echo "} neighbor 10.9.0.2 $BMAC; }"
} >"$RUNDIR/teraplane.conf"
NROUTES=$(grep -c "route 10" "$RUNDIR/teraplane.conf")
info "config declares $NROUTES routes"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start (boot with $NROUTES routes)"; finish; exit 1; }
pass "the daemon booted with ~2048 routes"

section "a destination inside the large table forwards correctly"
expect_ping "hostA reaches 10.100.5.10 (covered by a bulk /24)" $T-a 10.100.5.10

section "LPM still holds among thousands: the /32 needle beats its covering /24"
expect_show "10.100.5.42 selects the /32 (not the covering /24)" "$SOCK" "10.100.5.42/32" -- show route 10.100.5.42
expect_show "10.100.5.99 selects the covering /24"               "$SOCK" "10.100.5.0/24"  -- show route 10.100.5.99
expect_show "a route in the middle of the range resolves"        "$SOCK" "10.104.128.0/24|10.9.0.2" -- show route 10.104.128.7

section "the route count reflects the full table"
n=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE "10\.(10[0-7])\.")
info "show routes lists $n of the bulk routes"
[ "${n:-0}" -ge 2000 ] && pass "show routes reports the full large table ($n)" || fail "route count too low ($n)"

section "the daemon stays responsive under the large table"
expect_show "show status still responds"       "$SOCK" "generation" -- status
expect_ping "forwarding still works after the scale checks" $T-a 10.100.5.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
