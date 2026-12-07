#!/usr/bin/env bash
# 35 — a single bridge domain with THREE kinds of member at once: a LOCAL afpacket
# port, a VXLAN tunnel (remote site), and a BVI (L3 gateway). This is the branch-
# office gateway pattern: local hosts, remote hosts over the overlay, and a routed
# client all share one stretched L2 segment with one gateway.
#
#   client 10.0.0.10 ─ e35c gA [bd: local e35l + VXLAN + BVI irb.50 10.50.0.1] ═VXLAN═ gB [bd: local e35r]
#   local tenant 10.50.0.10 ─ e35l ┘                                              └ e35r ─ remote tenant 10.50.0.20
source "$(dirname "$0")/../lib/common.sh"
T=e35
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology"
nsadd $T-cli; nsadd $T-lo; nsadd $T-re
vlink ${T}c $T-cli eth0        # routed client (gA)
vlink ${T}l $T-lo  eth0        # local tenant (gA, L2 member)
vlink ${T}r $T-re  eth0        # remote tenant (gB, L2 member)
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-cli ip addr add 10.0.0.10/24 dev eth0;  innns $T-cli ip route add default via 10.0.0.1
innns $T-lo  ip addr add 10.50.0.10/24 dev eth0; innns $T-lo ip route add default via 10.50.0.1
innns $T-re  ip addr add 10.50.0.20/24 dev eth0; innns $T-re ip route add default via 10.50.0.1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}c  { driver afpacket; address 10.0.0.1/24; }
    ${T}l  { driver afpacket; bridge-domain bd; }
    ${T}ua { driver afpacket; address 192.168.50.1/24; }
    irb    { unit 50 { address 10.50.0.1/24; } }
}
bridge-domains { bd { vxlan { vni 50; local 192.168.50.1; remote 192.168.50.2; } l3-interface irb.50; mac 02:00:00:00:50:01; } }
routing { table main { } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}r  { driver afpacket; bridge-domain bd; }
    ${T}ub { driver afpacket; address 192.168.50.2/24; }
}
bridge-domains { bd { vxlan { vni 50; local 192.168.50.2; remote 192.168.50.1; } } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "L2 bridging across member types (local port <-> VXLAN)"
expect_ping "local tenant -> remote tenant (local member <-> VXLAN member)" $T-lo 10.50.0.20
expect_ping "remote tenant -> local tenant (VXLAN member <-> local member)" $T-re 10.50.0.10

section "Both tenants reach the BVI gateway (one from a local port, one over VXLAN)"
expect_ping "local tenant -> BVI 10.50.0.1"  $T-lo 10.50.0.1
expect_ping "remote tenant -> BVI 10.50.0.1 (over the overlay)" $T-re 10.50.0.1

section "A routed client reaches BOTH tenants via the BVI"
expect_ping "client -> local tenant 10.50.0.10 (routed -> local member)" $T-cli 10.50.0.10
expect_ping "client -> remote tenant 10.50.0.20 (routed -> VXLAN member)" $T-cli 10.50.0.20

section "show bridge-domains shows all member kinds"
expect_show "bd lists the local member ${T}l" "$SA" "${T}l" -- show bridge-domains
expect_show "bd is VXLAN vni 50"              "$SA" "vni 50|50" -- show bridge-domains
expect_show "bd binds the BVI irb.50"         "$SA" "irb.50|irb\\.50|BVI" -- show bridge-domains
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
