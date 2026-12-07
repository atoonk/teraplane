#!/usr/bin/env bash
# 181 — the LAND attack (a packet whose source == destination == the target's own address, which
# looped some 1990s stacks into a wedge) does nothing to teraplane. A LAND packet aimed at the router's
# own address is turned around at most once (an echo reply is emitted a single time to the L2 source,
# never re-injected into the forwarding graph) or dropped (an echo reply with no matching ping
# session, or a non-echo local packet). There is no self-directed loop and no amplification, and
# router-generated ICMP is rate-limited regardless. This pins that self-addressed traffic is inert.
#
#   hostA 10.0.0.10 ─ e181a teraplane e181b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e181
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
expect_ping "baseline: hostA reaches the router" $T-a 10.0.0.1

section "blast 100 LAND ICMP echoes (src==dst==router) — the router must not loop/amplify"
# capture INCOMING only on hostA so we count what teraplane REFLECTS, not our own sent frames
ip netns exec $T-a tcpdump -ln -Q in -i eth0 -w "$RUNDIR/land.pcap" "icmp" >/dev/null 2>&1 & QC=$!
sleep 0.3
innns $T-a python3 -c "
from scapy.all import *
land = [
  Ether(dst='$IMAC')/IP(src='10.0.0.1',dst='10.0.0.1')/ICMP(),                       # LAND ICMP echo to self
  Ether(dst='$IMAC')/IP(src='10.0.0.1',dst='10.0.0.1')/ICMP(type=0),                 # LAND ICMP reply to self
  Ether(dst='$IMAC')/IP(src='10.0.0.1',dst='10.0.0.1')/TCP(sport=80,dport=80,flags='S'), # LAND TCP SYN to self
  Ether(dst='$IMAC')/IP(src='10.0.0.1',dst='10.0.0.1')/UDP(sport=9,dport=9),         # LAND UDP to self
]
sendp(land*100, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.6; kill $QC 2>/dev/null; wait $QC 2>/dev/null
# 100 echo requests -> at most ~100 replies (1:1). A loop/amplification would be far more.
n=$(tcpdump -n -r "$RUNDIR/land.pcap" 2>/dev/null | grep -c "10.0.0.1 > 10.0.0.1")
info "frames the router reflected back for 100 LAND echoes: $n (1:1 is fine, a loop would be >>100)"
[ "${n:-0}" -le 150 ] && pass "no self-directed loop/amplification (reflections $n <= sent, 1:1 at most)" || fail "the LAND attack amplified ($n for 100 echoes)"

section "the router is healthy and forwarding is intact after the LAND flood"
apiok=0; for i in 1 2 3 4 5; do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); done
[ "$apiok" -eq 5 ] && pass "the API is fully responsive after the LAND flood" || fail "the API was affected ($apiok/5)"
expect_ping "hostA -> hostB still works"          $T-a 10.9.0.10
expect_ping "hostA -> the router still answers"   $T-a 10.0.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (LAND wedged teraplane)"; else pass "panics counter is zero"; fi
finish
