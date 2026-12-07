#!/usr/bin/env bash
# 451 — a GRE tunnel that lives in a routing table other than main.
#
# On gA the customer host sits in table `cust`, the underlay port and the tunnel
# in table `under`, and MAIN has no route to anything. The route into the tunnel
# is written in `cust`; the tunnel resolves its endpoint in `under`; a
# decapsulated packet is looked up in `under` and reaches the customer only
# through an explicit next-table leak. Before this lab the tunnel-egress route
# always landed in main and the outer packet was resolved in whichever table the
# inner packet arrived from (found on the EC2 two-driver ring: the route never
# existed in the table it was written in, `show route` said "no match").
#
#   hostA 10.0.0.10 ─ gA [cust | under: gre0 key 42] ═══ 192.168.100.0/24 ═══ gB [main] ─ hostB 10.1.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e451
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (two daemons, shared underlay veth)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0
vlink ${T}hb $T-hb eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0
innns $T-ha ip route add default via 10.0.0.1
innns $T-hb ip addr add 10.1.0.10/24 dev eth0
innns $T-hb ip route add default via 10.1.0.1

cat >"$RUNDIR/a.conf" <<EOC
system { hostname ${T}-a; }
interfaces {
    ${T}ua { driver afpacket; address 192.168.100.1/24; table under; }
    ${T}ha { driver afpacket; address 10.0.0.1/24; table cust; }
    gre0   { tunnel { source 192.168.100.1; destination 192.168.100.2; key 42; } table under; }
}
routing {
    table main  { }
    table cust  { route 10.1.0.0/24 { tunnel gre0; } }
    table under { route 10.0.0.0/24 { next-table cust; } }
}
EOC
cat >"$RUNDIR/b.conf" <<EOC
system { hostname ${T}-b; }
interfaces {
    ${T}ub { driver afpacket; address 192.168.100.2/24; }
    ${T}hb { driver afpacket; address 10.1.0.1/24; }
    gre0   { tunnel { source 192.168.100.2; destination 192.168.100.1; key 42; } }
}
routing { table main { route 10.0.0.0/24 { tunnel gre0; } } }
EOC
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "The tunnel route is in the table it was written in"
expect_show   "gA: show routes -table cust lists 10.1.0.0/24 via gre0" "$SA" "10\.1\.0\.0/24.*gre0" -- show routes -table cust
expect_noshow "gA: main has no tunnel route"                            "$SA" "gre0"               -- show routes -table main
expect_show   "gA: route lookup in cust hits the FIB"                   "$SA" "gre0"               -- show route 10.1.0.10 -table cust
expect_show   "gA: show tunnels lists gre0"                              "$SA" "gre0"               -- show tunnels

section "Traffic: encap resolves the endpoint in the tunnel's table, decap lands there"
expect_ping "hostA -> hostB (cust -> gre0, outer via table under)" $T-ha 10.1.0.10
expect_ping "hostB -> hostA (decap in under, leak into cust)"      $T-hb 10.0.0.10
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "proto 47" "$CAP"
_ping $T-ha "" 10.1.0.10 >/dev/null 2>&1
stop_capture
pcap_has "the underlay carries GRE between the endpoints" "$CAP" "192\.168\.100\.[12] > 192\.168\.100\.[12]: GREv0"
pcap_has "the inner packet is the customer's"             "$CAP" "10\.[01]\.0\.10 > 10\.[01]\.0\.10"

section "Isolation: without the leak a decapsulated packet has no way into cust"
rc "$SA" delete routing table under route 10.0.0.0/24 >/dev/null 2>&1
expect_ok "commit: drop the leak" rc "$SA" commit
sleep 0.5
expect_noping "hostB -> hostA fails (decap looked up in under, no route)" $T-hb 10.0.0.10
rc "$SA" set routing table under route 10.0.0.0/24 next-table cust >/dev/null 2>&1
expect_ok "commit: leak back" rc "$SA" commit
sleep 0.5
expect_ping "hostB -> hostA works again" $T-hb 10.0.0.10

section "Live commit: moving the tunnel to main takes its endpoint resolution along"
rc "$SA" set interfaces gre0 table main >/dev/null 2>&1
expect_ok "commit: gre0 into main" rc "$SA" commit
sleep 0.5
expect_noping "hostA -> hostB fails: main cannot reach 192.168.100.2" $T-ha 10.1.0.10
expect_show "gA: the cust route still points at gre0" "$SA" "10\.1\.0\.0/24.*gre0" -- show routes -table cust
rc "$SA" set interfaces gre0 table under >/dev/null 2>&1
expect_ok "commit: gre0 back into under" rc "$SA" commit
sleep 0.5
expect_ping "hostA -> hostB works again" $T-ha 10.1.0.10
expect_ping "hostB -> hostA works again" $T-hb 10.0.0.10
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi
finish
