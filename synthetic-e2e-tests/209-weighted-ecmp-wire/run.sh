#!/usr/bin/env bash
# 209 — weighted ECMP on the wire. A route with two next-hops of unequal weight (1 vs 3) must split
# flows roughly in that proportion across the two egress paths. Prior coverage tested the config->RIB->
# dataplane weighting in Go; this drives many distinct flows through the real daemon and measures the
# per-path share on the two egress ports, confirming the ~1:3 split and per-flow consistency.
#
#   hostA 10.0.0.10 ─ e209a teraplane e209b ─ nextB 10.9.0.2  (weight 1)
#                              teraplane e209c ─ nextC 10.8.0.2  (weight 3)   [dest 10.20.0.0/24 via both]
source "$(dirname "$0")/../lib/common.sh"
T=e209
SOCK="$RUNDIR/$T.sock"

section "Topology (two weighted next-hops to 10.20.0.0/24)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip addr add 10.8.0.2/24 dev eth0
MACB=$(innns $T-b cat /sys/class/net/eth0/address); MACC=$(innns $T-c cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 {
            next-hop 10.9.0.2 weight 1;
            next-hop 10.8.0.2 weight 3;
        }
    }
    neighbor 10.9.0.2 $MACB;
    neighbor 10.8.0.2 $MACC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_show "the weighted route is installed" "$SOCK" "10.20.0.0/24" -- show routes
IMAC=$(cat /sys/class/net/${T}a/address)

section "drive many distinct flows and measure the per-path share"
CB="$RUNDIR/b.pcap"; CC="$RUNDIR/c.pcap"
ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" "ip and dst net 10.20.0.0/24" >/dev/null 2>&1 & QB=$!
ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" "ip and dst net 10.20.0.0/24" >/dev/null 2>&1 & QC=$!
sleep 0.4
innns $T-a python3 -c "
from scapy.all import *
# 240 distinct flows: vary destination host across the /24 so the flow hash spreads
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.%d'%(1+(i%240)))/UDP(sport=1024+i,dport=80)/Raw(b'x') for i in range(240)]
# 4ms pacing: at 2ms the burst rides the afpacket ring's absorption margin and
# the total lands within a few packets of the 200 threshold on a loaded box.
sendp(pkts, iface='eth0', inter=0.004, verbose=0)
" 2>/dev/null
sleep 0.8; kill $QB $QC 2>/dev/null; wait $QB $QC 2>/dev/null
nb=$(tcpdump -nr "$CB" 2>/dev/null | grep -c "> 10.20.0"); nc=$(tcpdump -nr "$CC" 2>/dev/null | grep -c "> 10.20.0")
tot=$((nb+nc))
info "path B (weight 1): $nb ; path C (weight 3): $nc ; total $tot"
[ "$tot" -ge 200 ] && pass "nearly all flows were forwarded across the two paths ($tot/240)" || fail "too few flows forwarded ($tot)"
# weight 3:1 -> path C should carry the clear majority (expect ~75%); allow a generous band for hashing
if [ "$tot" -gt 0 ] && [ "$nc" -gt "$nb" ] && [ $((nc*100/tot)) -ge 55 ] && [ $((nc*100/tot)) -le 90 ]; then
	pass "the split tracks the 1:3 weighting (path C carries $((nc*100/tot))%)"
else
	fail "the split does not track the weighting (B=$nb C=$nc)"
fi

section "per-flow consistency: one flow always takes the same path"
CB2="$RUNDIR/b2.pcap"; capture $T-b eth0 "ip and dst net 10.20.0.0/24" "$CB2"
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.77')/UDP(sport=5555,dport=80)/Raw(b'y')]*20, iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
onb=$(tcpdump -nr "$CB2" 2>/dev/null | grep -c "10.20.0.77")
# the same 5-tuple must be all-or-nothing on path B (it hashes to exactly one path)
if [ "$onb" -eq 0 ] || [ "$onb" -ge 18 ]; then pass "the single flow is pinned to one path (B saw $onb/20)"; else fail "a single flow was split across paths (B saw $onb/20)"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
