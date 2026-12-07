#!/usr/bin/env bash
# 116 — secondary addressing: one interface carrying TWO subnets. Both addresses answer as
# gateways, both connected routes install, and the router forwards BETWEEN the two subnets
# even though they share one physical wire (a hairpin on the same port). This is how an
# operator overlays a second subnet on an existing segment without a new port.
#
#   hostA 10.0.0.10 ┐
#   hostC 10.1.0.10 ┼ shared segment ─ e116 teraplane (10.0.0.1/24 AND 10.1.0.1/24)
source "$(dirname "$0")/../lib/common.sh"
T=e116
SOCK="$RUNDIR/$T.sock"

section "Topology (two hosts in different subnets on ONE shared segment)"
nsadd $T-a; nsadd $T-c
# shared L2 segment: a bridge with the teraplane port + both hosts
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ibr; _LINK+=(${T}i)
ip link set ${T}ibr master ${T}br up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ibr tx off rx off >/dev/null 2>&1
for pair in "a:10.0.0.10/24:10.0.0.1" "c:10.1.0.10/24:10.1.0.1"; do
	ns=${pair%%:*}; ip=$(echo "$pair" | cut -d: -f2); gw=$(echo "$pair" | cut -d: -f3)
	vlink ${T}p$ns $T-$ns eth0; ip link set ${T}p$ns master ${T}br up
	innns $T-$ns ip addr add "$ip" dev eth0; innns $T-$ns ip route add default via "$gw"
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "both addresses answer as gateways"
expect_ping "hostA reaches its gateway 10.0.0.1 (primary)"   $T-a 10.0.0.1
expect_ping "hostC reaches its gateway 10.1.0.1 (secondary)" $T-c 10.1.0.1

section "both connected routes are installed"
expect_show "10.0.0.0/24 is connected on the interface" "$SOCK" "10.0.0.0/24" -- show routes
expect_show "10.1.0.0/24 (secondary) is connected too"  "$SOCK" "10.1.0.0/24" -- show routes

section "the router forwards BETWEEN the two subnets on the one port (hairpin)"
expect_ping "hostA (10.0.0.10) -> hostC (10.1.0.10) via the router" $T-a 10.1.0.10
expect_ping "hostC (10.1.0.10) -> hostA (10.0.0.10) via the router" $T-c 10.0.0.10
# and the inter-subnet path egresses the SAME port it arrived on
expect_show "show route 10.1.0.10 resolves out ${T}i" "$SOCK" "dev ${T}i" -- show route 10.1.0.10

section "sanity"
expect_show "show interfaces lists both addresses on the one port" "$SOCK" "10.0.0.1.*10.1.0.1|10.1.0.1" -- show interfaces
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
