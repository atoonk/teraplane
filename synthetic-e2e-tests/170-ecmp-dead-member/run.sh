#!/usr/bin/env bash
# 170 — static ECMP with a dead member blackholes part of the traffic (documented boundary). ECMP
# hashes each flow to one of the configured next-hops. If one next-hop is unresolvable (nothing
# answers its ARP), teraplane does NOT health-check or skip it - the flows that hash to the dead member
# are simply dropped (arp-pending), so roughly 1/N of flows blackhole. Static ECMP has no fast
# failover; withdrawing the dead path (via a config change, or the RIB agent / a health checker) is
# what restores full delivery. This pins that boundary and shows the withdraw fix.
#
#   hostA 10.0.0.10 ─ e170a teraplane e170b ─ hostB 10.1.0.10 (owns 10.20.0.0/24)
#   route 10.20.0.0/24 -> { 10.1.0.10 (live) , 10.1.0.99 (DEAD) }
source "$(dirname "$0")/../lib/common.sh"
T=e170
SOCK="$RUNDIR/$T.sock"
arppend() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="arp-pending"{print $3+0}'; }
# send 30 UDP flows (varying source port) hostA->10.20.0.5, count how many reach hostB
sendflows() { innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$1')/IP(src='10.0.0.10',dst='10.20.0.5')/UDP(sport=p,dport=9)/Raw(b'x') for p in range(20000,20030)], iface='eth0', verbose=0)" 2>/dev/null; }

section "Topology (ECMP with one live and one dead next-hop)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.1.0.10/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
innns $T-b ip addr add 10.20.0.5/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 {
            next-hop 10.1.0.10;
            next-hop 10.1.0.99;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-b ping -c1 -W1 10.1.0.1 >/dev/null 2>&1; sleep 0.3
IMAC=$(cat /sys/class/net/${T}a/address)

section "with a dead member, ~half the flows blackhole (no health-check / no skip)"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "udp and dst 10.20.0.5" "$CAP"
p0=$(arppend)
sendflows "$IMAC"
sleep 0.5; stop_capture
live=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "10.20.0.5.9")
dead=$(( $(arppend) - ${p0:-0} ))
info "30 flows -> reached the live member: $live ; blackholed to the dead member: $dead"
[ "$live" -ge 3 ] && pass "some flows were delivered via the LIVE next-hop ($live)" || fail "no flows reached the live member ($live)"
[ "$dead" -ge 3 ] && pass "some flows blackholed to the DEAD next-hop (arp-pending +$dead) - not skipped" || fail "the dead member did not blackhole ($dead)"

section "mitigation: withdraw the dead next-hop -> all flows are delivered"
# replace the route with only the live next-hop (delete the whole route, re-add single-path)
rc "$SOCK" delete routing table main route 10.20.0.0/24 >/dev/null 2>&1
rc "$SOCK" set routing table main route 10.20.0.0/24 next-hop 10.1.0.10 >/dev/null 2>&1
rc "$SOCK" commit -comment "drop-dead-member" >/dev/null 2>&1
expect_show "the route now resolves via the single live next-hop" "$SOCK" "10.1.0.10" -- show route 10.20.0.5
CAP2="$RUNDIR/b2.pcap"; capture $T-b eth0 "udp and dst 10.20.0.5 and udp dst port 8" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.5')/UDP(sport=p,dport=8)/Raw(b'y') for p in range(21000,21030)], iface='eth0', verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
live2=$(tcpdump -n -r "$CAP2" 2>/dev/null | grep -c "10.20.0.5.8")
info "after withdrawing the dead member: reached hostB: $live2 / 30"
[ "$live2" -ge 25 ] && pass "with only the live next-hop, effectively all flows are delivered ($live2/30)" || fail "flows still lost after the withdraw ($live2/30)"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
