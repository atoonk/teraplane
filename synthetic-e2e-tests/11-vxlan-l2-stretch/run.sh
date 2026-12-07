#!/usr/bin/env bash
# 11 — VXLAN L2 stretch across two daemons. Two tenant hosts sit on the SAME IP
# subnet at two "sites"; teraplane bridges them over a VXLAN (VNI 100) tunnel on a
# shared v4 underlay. Validates stretched L2 reachability (v4 + v6), MAC learning
# across the VXLAN, BUM head-end replication, and the UDP/4789 encap on the wire.
#
#   hostA 10.100.0.10 ─ faA ┐                                  ┌ faB ─ hostB 10.100.0.20   (same /24, stretched)
#                     gA(ov) │ VXLAN vni100 / UDP4789 over ... │ gB(ov)
#                     uA 192.168.50.1 ═══════ underlay veth ═══════ 192.168.50.2 uB
source "$(dirname "$0")/../lib/common.sh"
T=e11
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (two daemons, VXLAN over a shared underlay)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}fa $T-ha eth0        # tenant hostA <-> gA (untagged bridge member)
vlink ${T}fb $T-hb eth0        # tenant hostB <-> gB
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
# tenant hosts share one stretched subnet (no gateway needed: pure L2)
innns $T-ha ip addr add 10.100.0.10/24 dev eth0
innns $T-ha ip -6 addr add 2001:db8:100::10/64 dev eth0 nodad
innns $T-hb ip addr add 10.100.0.20/24 dev eth0
innns $T-hb ip -6 addr add 2001:db8:100::20/64 dev eth0 nodad

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}fa { driver afpacket; bridge-domain ov; }
    ${T}ua { driver afpacket; address 192.168.50.1/24; }
}
bridge-domains { ov { vxlan { vni 100; local 192.168.50.1; remote 192.168.50.2; } } }
routing { table main { } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}fb { driver afpacket; bridge-domain ov; }
    ${T}ub { driver afpacket; address 192.168.50.2/24; }
}
bridge-domains { ov { vxlan { vni 100; local 192.168.50.2; remote 192.168.50.1; } } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "Stretched L2 reachability across the VXLAN (same subnet, two sites)"
expect_ping  "hostA -> hostB over VXLAN (v4)"  $T-ha 10.100.0.20
expect_ping6 "hostA -> hostB over VXLAN (v6)"  $T-ha 2001:db8:100::20
expect_ping  "hostB -> hostA over VXLAN (v4)"  $T-hb 10.100.0.10

section "On-wire: the underlay carries VXLAN (UDP 4789, VNI 100)"
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "udp port 4789" "$CAP"
_ping $T-ha "" 10.100.0.20 >/dev/null 2>&1
stop_capture
pcap_has "underlay is UDP/4789 between the VTEPs" "$CAP" "192\.168\.50\.[12]\.[0-9]+ > 192\.168\.50\.[12]\.4789"
pcap_has "frames are VXLAN with VNI 100"          "$CAP" "VXLAN.*vni 100|vni 100"
pcap_has "the tenant inner frame is carried"      "$CAP" "10\.100\.0\.[12]0 > 10\.100\.0\.[12]0"

section "MAC learning across the VXLAN + show bridge-domains"
HA=$(innns $T-ha cat /sys/class/net/eth0/address)
HB=$(innns $T-hb cat /sys/class/net/eth0/address)
expect_show "gA bridge-domain ov shows the VXLAN vni 100" "$SA" "vni 100|100" -- show bridge-domains
expect_show "gA learned hostA locally"    "$SA" "$(echo $HA|tr a-z A-Z)|$HA" -- show bridge-domains
expect_show "gA learned hostB over VXLAN" "$SA" "$(echo $HB|tr a-z A-Z)|$HB" -- show bridge-domains
expect_show "gB bridge-domain ov lists the remote VTEP 192.168.50.1" "$SB" "192.168.50.1" -- show bridge-domains

section "Negative: a host outside the tenant subnet is unreachable"
expect_noping "hostA -> 10.100.0.99 (no such tenant)" $T-ha 10.100.0.99
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
