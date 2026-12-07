#!/usr/bin/env bash
# 31 — IRB on a VXLAN segment: a BVI is the L3 gateway for a VXLAN-stretched L2
# domain, so a routed client on another subnet reaches a VXLAN tenant host by
# routing INTO the overlay via the BVI. Composes VXLAN (11) + IRB/BVI (05):
# the bridge domain has both a vxlan{} block and an l3-interface (irb.10).
#
#   client 10.0.0.10 ─ e31c gA [bd: vxlan vni100 + BVI irb.10 10.100.0.1] ═VXLAN═ gB [bd] ─ tenant 10.100.0.20
source "$(dirname "$0")/../lib/common.sh"
T=e31
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (routed client + BVI-on-VXLAN gateway on gA, tenant on gB)"
nsadd $T-cli; nsadd $T-t
vlink ${T}c $T-cli eth0        # client <-> gA (routed)
vlink ${T}t $T-t   eth0        # tenant <-> gB (L2 member of the VXLAN bd)
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-cli ip addr add 10.0.0.10/24 dev eth0; innns $T-cli ip route add default via 10.0.0.1
innns $T-t   ip addr add 10.100.0.20/24 dev eth0; innns $T-t ip route add default via 10.100.0.1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}c  { driver afpacket; address 10.0.0.1/24; }
    ${T}ua { driver afpacket; address 192.168.50.1/24; }
    irb    { unit 10 { address 10.100.0.1/24; } }
}
bridge-domains { bd { vxlan { vni 100; local 192.168.50.1; remote 192.168.50.2; } l3-interface irb.10; mac 02:00:00:00:10:01; } }
routing { table main { } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}t  { driver afpacket; bridge-domain bd; }
    ${T}ub { driver afpacket; address 192.168.50.2/24; }
}
bridge-domains { bd { vxlan { vni 100; local 192.168.50.2; remote 192.168.50.1; } } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "The tenant reaches its BVI gateway across the VXLAN overlay"
expect_ping "tenant -> BVI gateway 10.100.0.1 (ARP answered over VXLAN)" $T-t 10.100.0.1

section "A routed client reaches the VXLAN tenant via the BVI (route INTO the overlay)"
expect_ping "client -> tenant 10.100.0.20 (routed BVI -> VXLAN)" $T-cli 10.100.0.20
expect_ping "tenant -> client 10.0.0.10 (return via the BVI)"    $T-t 10.0.0.10
http_server $T-t 10.100.0.20 80 "tenant"
expect_http "client -> tenant:80 over the overlay" $T-cli "http://10.100.0.20/"

section "On the wire: the client's traffic is VXLAN-encapsulated to the tenant site"
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "udp port 4789" "$CAP"
_ping $T-cli "" 10.100.0.20 >/dev/null 2>&1
stop_capture
pcap_has "underlay carries VXLAN vni 100" "$CAP" "vni 100"
pcap_has "the tenant destination rides inside the overlay" "$CAP" "10\.100\.0\.20"

section "show bridge-domains shows VXLAN + the BVI"
expect_show "bd binds the BVI irb.10"       "$SA" "irb.10|irb\\.10|BVI" -- show bridge-domains
expect_show "bd is VXLAN vni 100"           "$SA" "vni 100|100" -- show bridge-domains
expect_show "the tenant is a neighbor on the BVI" "$SA" "10.100.0.20" -- show neighbors
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
