#!/usr/bin/env bash
# 162 — the bridge's loop protection is hairpin filtering, and there is NO spanning tree. A flooded
# frame (broadcast / unknown-unicast) is sent to every OTHER member of the domain but NEVER back out
# the port it arrived on - that source-port hairpin drop is what keeps a single switch from echoing a
# frame to its sender. But teraplane has no STP and no L2 hop count, so it cannot break a loop formed by
# EXTERNAL cabling (two member ports patched together): that is the operator's responsibility. This
# pins the hairpin behavior on the wire and confirms there is no spanning-tree feature to rely on.
#
#   hostA 10.0.0.10 ┐
#   hostB 10.0.0.11 ┼ bridge-domain bd (e162a / e162b / e162c) teraplane
#   hostC 10.0.0.12 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e162
SOCK="$RUNDIR/$T.sock"

section "Topology (a 3-member bridge domain)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
for pair in "a:10" "b:11" "c:12"; do
	ns=${pair%%:*}; ip=${pair#*:}
	vlink ${T}$ns $T-$ns eth0
	innns $T-$ns ip addr add 10.0.0.$ip/24 dev eth0
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; bridge-domain bd; }
    ${T}b { driver afpacket; bridge-domain bd; }
    ${T}c { driver afpacket; bridge-domain bd; }
}
bridge-domains {
    bd {
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.11 >/dev/null 2>&1   # warm L2 learning

section "a broadcast floods to the OTHER members but NOT back to its sender (hairpin drop)"
# capture INCOMING only on each host so we see what teraplane delivered (not the local outgoing copy)
ip netns exec $T-a tcpdump -ln -Q in -i eth0 -w "$RUNDIR/a.pcap" "udp port 7777" >/dev/null 2>&1 & QA=$!
ip netns exec $T-b tcpdump -ln -Q in -i eth0 -w "$RUNDIR/b.pcap" "udp port 7777" >/dev/null 2>&1 & QB=$!
ip netns exec $T-c tcpdump -ln -Q in -i eth0 -w "$RUNDIR/c.pcap" "udp port 7777" >/dev/null 2>&1 & QC=$!
sleep 0.4
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(src='10.0.0.10',dst='10.0.0.255')/UDP(sport=1,dport=7777)/Raw(b'bcast'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; kill $QA $QB $QC 2>/dev/null; wait $QA $QB $QC 2>/dev/null
pcap_has  "hostB received the flooded broadcast"                     "$RUNDIR/b.pcap" "10\.0\.0\.10\.1 > 10\.0\.0\.255\.7777"
pcap_has  "hostC received the flooded broadcast"                     "$RUNDIR/c.pcap" "10\.0\.0\.10\.1 > 10\.0\.0\.255\.7777"
pcap_lacks "hostA did NOT receive its OWN broadcast back (hairpin drop)" "$RUNDIR/a.pcap" "7777"

section "ordinary bridged reachability works"
expect_ping "hostA -> hostB (bridged)" $T-a 10.0.0.11
expect_ping "hostA -> hostC (bridged)" $T-a 10.0.0.12

section "there is NO spanning-tree feature (a spanning-tree config is rejected)"
cat >"$RUNDIR/bad.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; bridge-domain bd; } }
bridge-domains { bd { spanning-tree; } }
routing { table main { } }
EOF
expect_reject_config "a bridge-domain 'spanning-tree' statement is rejected (no STP)" "$RUNDIR/bad.conf" "unknown|spanning-tree|invalid"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
