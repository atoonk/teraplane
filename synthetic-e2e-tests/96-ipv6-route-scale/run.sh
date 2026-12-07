#!/usr/bin/env bash
# 96 — the IPv6 FIB at scale (scenario 80 was v4). ~2048 v6 routes are installed; a
# specific v6 destination forwards, longest-prefix-match picks the right entry among
# thousands, the count reflects them all, and the daemon stays responsive with no panics.
#
#   hostA 2001:db8:a::10 ─ e96a teraplane e96b ─ hostB 2001:db8:9::2 (owns 2001:db8:100:5::10)
source "$(dirname "$0")/../lib/common.sh"
T=e96
SOCK="$RUNDIR/$T.sock"

section "Topology + a config carrying ~2048 IPv6 routes"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:9::2/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:9::1
innns $T-b ip -6 addr add 2001:db8:100:5::10/128 dev eth0 nodad   # a dst inside a bulk route
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
{
	echo "system { hostname $T; }"
	echo "interfaces { ${T}a { driver afpacket; address 2001:db8:a::1/64; } ${T}b { driver afpacket; address 2001:db8:9::1/64; } }"
	echo "routing { table main {"
	for a in $(seq 0 7); do
		for b in $(seq 0 255); do printf '    route 2001:db8:1%02x:%x::/64 { next-hop 2001:db8:9::2; }\n' "$a" "$b"; done
	done
	echo "    route 2001:db8:100:5::42/128 { next-hop 2001:db8:9::2; }"   # LPM needle
	echo "} neighbor 2001:db8:9::2 $BMAC; }"
} >"$RUNDIR/teraplane.conf"
NROUTES=$(grep -c "route 2001" "$RUNDIR/teraplane.conf")
info "config declares $NROUTES v6 routes"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start with $NROUTES v6 routes"; finish; exit 1; }
pass "the daemon booted with ~2048 v6 routes"

section "a v6 destination inside the large table forwards"
expect_ping6 "hostA reaches 2001:db8:100:5::10 (covered by a bulk /64)" $T-a 2001:db8:100:5::10

section "LPM among thousands: the /128 needle beats its covering /64"
expect_show "2001:db8:100:5::42 selects the /128"  "$SOCK" "2001:db8:100:5::42/128" -- show route 2001:db8:100:5::42
expect_show "2001:db8:100:5::99 selects the /64"   "$SOCK" "2001:db8:100:5::/64"    -- show route 2001:db8:100:5::99

section "the route count reflects the full v6 table"
n=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE "2001:db8:1[0-9a-f][0-9a-f]:")
info "show routes lists $n bulk v6 routes"
[ "${n:-0}" -ge 2000 ] && pass "show routes reports the full large v6 table ($n)" || fail "v6 route count too low ($n)"

section "the daemon stays responsive"
expect_show "status responds under the large v6 table" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
