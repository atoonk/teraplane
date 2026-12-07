#!/usr/bin/env bash
# 34 — GRE hub-and-spoke: a hub daemon terminates TWO GRE tunnels (one per branch)
# and routes BETWEEN them, so two branches reach each other through the hub. Tests
# multiple GRE tunnels on one daemon + inter-tunnel transit routing.
#
#   hostB1 10.1.0.10 ─ gB1 ═gre═ ┐                    ┌ ═gre═ gB2 ─ hostB2 10.2.0.10
#                                gHUB (gre0->b1, gre1->b2) routes 10.1<->10.2
source "$(dirname "$0")/../lib/common.sh"
T=e34
SH="$RUNDIR/h.sock"; S1="$RUNDIR/b1.sock"; S2="$RUNDIR/b2.sock"

section "Topology (hub + two branches on a shared underlay)"
nsadd $T-h1; nsadd $T-h2
vlink ${T}f1 $T-h1 eth0; vlink ${T}f2 $T-h2 eth0
# shared underlay L2 segment for the three daemons' underlay ports
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
for x in h a b; do
	ip link add ${T}u$x type veth peer name ${T}u${x}br; _LINK+=(${T}u$x)
	ip link set ${T}u${x}br master ${T}br up; ip link set ${T}u$x up
	ethtool -K ${T}u$x tx off rx off >/dev/null 2>&1; ethtool -K ${T}u${x}br tx off rx off >/dev/null 2>&1
done
innns $T-h1 ip addr add 10.1.0.10/24 dev eth0; innns $T-h1 ip route add default via 10.1.0.1
innns $T-h2 ip addr add 10.2.0.10/24 dev eth0; innns $T-h2 ip route add default via 10.2.0.1

cat >"$RUNDIR/h.conf" <<EOF
system { hostname ${T}-hub; }
interfaces {
    ${T}uh { driver afpacket; address 192.168.100.1/24; }
    gre0   { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
    gre1   { tunnel { source 192.168.100.1; destination 192.168.100.3; } }
}
routing { table main {
    route 10.1.0.0/24 { tunnel gre0; }
    route 10.2.0.0/24 { tunnel gre1; }
} }
EOF
cat >"$RUNDIR/b1.conf" <<EOF
system { hostname ${T}-b1; }
interfaces {
    ${T}ua { driver afpacket; address 192.168.100.2/24; }
    ${T}f1 { driver afpacket; address 10.1.0.1/24; }
    gre0   { tunnel { source 192.168.100.2; destination 192.168.100.1; } }
}
routing { table main { route 0.0.0.0/0 { tunnel gre0; } } }
EOF
cat >"$RUNDIR/b2.conf" <<EOF
system { hostname ${T}-b2; }
interfaces {
    ${T}ub { driver afpacket; address 192.168.100.3/24; }
    ${T}f2 { driver afpacket; address 10.2.0.1/24; }
    gre0   { tunnel { source 192.168.100.3; destination 192.168.100.1; } }
}
routing { table main { route 0.0.0.0/0 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/h.conf"  "$SH" || { fail "hub start"; finish; exit 1; }
start_teraplane "$RUNDIR/b1.conf" "$S1" || { fail "b1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/b2.conf" "$S2" || { fail "b2 start"; finish; exit 1; }

section "Each branch reaches the hub, and the branches reach EACH OTHER via the hub"
expect_ping "branch1 host -> hub tunnel endpoint side" $T-h1 10.2.0.10   # transit b1 -> hub -> b2
expect_ping "branch2 host -> branch1 host (transit through the hub)" $T-h2 10.1.0.10
http_server $T-h2 10.2.0.10 80 "branch2"
expect_http "hostB1 -> hostB2:80 through the hub" $T-h1 "http://10.2.0.10/"

section "On the wire: GRE on both underlay legs (hub<->b1 and hub<->b2)"
CAP="$RUNDIR/u.pcap"; capture root ${T}uh "proto 47" "$CAP"
_ping $T-h1 "" 10.2.0.10 >/dev/null 2>&1
stop_capture
pcap_has "GRE hub<->branch1 (192.168.100.1<->.2)" "$CAP" "192\.168\.100\.[12] > 192\.168\.100\.[12]: GRE"
pcap_has "GRE hub<->branch2 (192.168.100.1<->.3)" "$CAP" "192\.168\.100\.[13] > 192\.168\.100\.[13]: GRE"

section "The hub shows both tunnels"
expect_show "hub show tunnels lists gre0" "$SH" "gre0" -- show tunnels
expect_show "hub show tunnels lists gre1" "$SH" "gre1" -- show tunnels
if rc "$SH" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "hub panics nonzero"; else pass "hub panics counter is zero"; fi

finish
