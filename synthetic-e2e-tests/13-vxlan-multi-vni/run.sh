#!/usr/bin/env bash
# 13 — two VXLAN segments (VNI 100 and VNI 200) sharing one underlay between two
# daemons. Each VNI is an isolated bridge domain; the same underlay VTEP pair
# carries both. Validates per-VNI reachability, VNI isolation (a host in one VNI
# cannot reach a host that only exists in the other, even on the same IP subnet),
# and both VNIs demultiplexing correctly on the wire.
#
#   VNI100: hostA1 10.50.0.10 ── gA(ov1) ══ underlay ══ gB(ov1) ── hostB1 10.50.0.11
#   VNI200: hostA2 10.50.0.20 ── gA(ov2) ══ underlay ══ gB(ov2) ── hostB2 10.50.0.21
source "$(dirname "$0")/../lib/common.sh"
T=e13
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (two VNIs, four tenant hosts, one underlay)"
for h in ha1 ha2 hb1 hb2; do nsadd $T-$h; done
vlink ${T}a1 $T-ha1 eth0; vlink ${T}a2 $T-ha2 eth0
vlink ${T}b1 $T-hb1 eth0; vlink ${T}b2 $T-hb2 eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha1 ip addr add 10.50.0.10/24 dev eth0
innns $T-hb1 ip addr add 10.50.0.11/24 dev eth0
innns $T-ha2 ip addr add 10.50.0.20/24 dev eth0
innns $T-hb2 ip addr add 10.50.0.21/24 dev eth0

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}a1 { driver afpacket; bridge-domain ov1; }
    ${T}a2 { driver afpacket; bridge-domain ov2; }
    ${T}ua { driver afpacket; address 192.168.50.1/24; }
}
bridge-domains {
    ov1 { vxlan { vni 100; local 192.168.50.1; remote 192.168.50.2; } }
    ov2 { vxlan { vni 200; local 192.168.50.1; remote 192.168.50.2; } }
}
routing { table main { } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}b1 { driver afpacket; bridge-domain ov1; }
    ${T}b2 { driver afpacket; bridge-domain ov2; }
    ${T}ub { driver afpacket; address 192.168.50.2/24; }
}
bridge-domains {
    ov1 { vxlan { vni 100; local 192.168.50.2; remote 192.168.50.1; } }
    ov2 { vxlan { vni 200; local 192.168.50.2; remote 192.168.50.1; } }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "Per-VNI reachability"
expect_ping "VNI100: hostA1 -> hostB1" $T-ha1 10.50.0.11
expect_ping "VNI200: hostA2 -> hostB2" $T-ha2 10.50.0.21

section "VNI isolation (a host is invisible outside its VNI, same subnet)"
expect_noping "VNI100 hostA1 cannot reach VNI200 hostB2 (10.50.0.21)" $T-ha1 10.50.0.21
expect_noping "VNI200 hostA2 cannot reach VNI100 hostB1 (10.50.0.11)" $T-ha2 10.50.0.11

section "On-wire: both VNIs demultiplex over the shared underlay"
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "udp port 4789" "$CAP"
_ping $T-ha1 "" 10.50.0.11 >/dev/null 2>&1
_ping $T-ha2 "" 10.50.0.21 >/dev/null 2>&1
stop_capture
pcap_has "VNI 100 present on the underlay" "$CAP" "vni 100"
pcap_has "VNI 200 present on the underlay" "$CAP" "vni 200"

section "show bridge-domains lists both VXLAN segments"
expect_show "gA has ov1 / vni 100" "$SA" "ov1" -- show bridge-domains
expect_show "gA has ov2 / vni 200" "$SA" "ov2" -- show bridge-domains
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
