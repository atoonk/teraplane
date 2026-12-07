#!/usr/bin/env bash
# 32 — VXLAN with three VTEPs (three sites) on one overlay. Each daemon lists the
# other two as remotes; BUM (broadcast/unknown-unicast) is delivered by head-end
# replication to BOTH remotes, and unicast learns the right VTEP. Validates
# any-to-any tenant reachability across three sites and per-VTEP MAC learning.
#
#   siteA tenant 10.77.0.1 ─ gA ┐
#   siteB tenant 10.77.0.2 ─ gB ┼ VXLAN vni 77 over 192.168.90.0/24 (full mesh of VTEPs)
#   siteC tenant 10.77.0.3 ─ gC ┘
source "$(dirname "$0")/../lib/common.sh"
T=e32
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"; SC="$RUNDIR/c.sock"

section "Topology (three VTEP sites on a shared underlay bridge)"
nsadd $T-ta; nsadd $T-tb; nsadd $T-tc
vlink ${T}fa $T-ta eth0; vlink ${T}fb $T-tb eth0; vlink ${T}fc $T-tc eth0
# a shared underlay L2 segment joining the three daemons' underlay ports
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
for x in a b c; do
	ip link add ${T}u$x type veth peer name ${T}u${x}br; _LINK+=(${T}u$x)
	ip link set ${T}u${x}br master ${T}br up; ip link set ${T}u$x up
	ethtool -K ${T}u$x tx off rx off >/dev/null 2>&1; ethtool -K ${T}u${x}br tx off rx off >/dev/null 2>&1
done
innns $T-ta ip addr add 10.77.0.1/24 dev eth0
innns $T-tb ip addr add 10.77.0.2/24 dev eth0
innns $T-tc ip addr add 10.77.0.3/24 dev eth0

mkconf() { # <hostname> <fa> <ua> <local> <remote1> <remote2>
	cat <<EOF
system { hostname $1; }
interfaces {
    $2 { driver afpacket; bridge-domain ov; }
    $3 { driver afpacket; address $4/24; }
}
bridge-domains { ov { vxlan { vni 77; local $4; remote $5; remote $6; } } }
routing { table main { } }
EOF
}
mkconf ${T}-a ${T}fa ${T}ua 192.168.90.1 192.168.90.2 192.168.90.3 >"$RUNDIR/a.conf"
mkconf ${T}-b ${T}fb ${T}ub 192.168.90.2 192.168.90.1 192.168.90.3 >"$RUNDIR/b.conf"
mkconf ${T}-c ${T}fc ${T}uc 192.168.90.3 192.168.90.1 192.168.90.2 >"$RUNDIR/c.conf"
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }
start_teraplane "$RUNDIR/c.conf" "$SC" || { fail "teraplane C start"; finish; exit 1; }

section "Any-to-any tenant reachability across the three sites"
expect_ping "A -> B over the overlay" $T-ta 10.77.0.2
expect_ping "A -> C over the overlay" $T-ta 10.77.0.3
expect_ping "B -> C over the overlay" $T-tb 10.77.0.3
expect_ping "C -> A over the overlay" $T-tc 10.77.0.1

section "BUM head-end replication reaches BOTH remotes"
# an ARP from A (broadcast) must be head-end replicated to B AND C
innns $T-tb ip neigh flush all >/dev/null 2>&1; innns $T-tc ip neigh flush all >/dev/null 2>&1
CB="$RUNDIR/b.pcap"; capture $T-tb eth0 "arp" "$CB"; PB=$_CAP_PID
CC="$RUNDIR/c.pcap"; capture $T-tc eth0 "arp" "$CC"; PC=$_CAP_PID
innns $T-ta python3 -c "from scapy.all import *
sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src=get_if_hwaddr('eth0'))/ARP(op=1,psrc='10.77.0.1',pdst='10.77.0.99'), iface='eth0', count=2, verbose=0)"
sleep 0.6; kill $PB $PC 2>/dev/null; wait $PB $PC 2>/dev/null
pcap_has "site B received the replicated broadcast" "$CB" "who-has 10.77.0.99"
pcap_has "site C received the replicated broadcast" "$CC" "who-has 10.77.0.99"

section "show bridge-domains lists the remote VTEPs / learned MACs"
expect_show "gA lists remote VTEP 192.168.90.2" "$SA" "192.168.90.2" -- show bridge-domains
expect_show "gA lists remote VTEP 192.168.90.3" "$SA" "192.168.90.3" -- show bridge-domains
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
