#!/usr/bin/env bash
# 152 — IPv6 Duplicate Address Detection defense. When a host boots it sends a DAD Neighbor
# Solicitation with source :: (unspecified) for the address it wants to claim. If that address is
# already the router's, the router must DEFEND it by answering — and because the querier has no
# source address yet, the reply goes to all-nodes ff02::1, not unicast. teraplane does exactly this, and
# (like the ARP 0.0.0.0 probe) it does NOT learn a neighbor from the unspecified source. A DAD probe
# for an address the router does not own draws nothing. Scenario 44 covered ordinary NS/NA + glean;
# this pins the DAD/:: corner.
#
#   hostA 2001:db8:a::10 ─ e152a teraplane (owns 2001:db8:a::1)
source "$(dirname "$0")/../lib/common.sh"
T=e152
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a
vlink ${T}a $T-a eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 2001:db8:a::1/64;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1

section "a DAD NS (src ::) for the router's own address draws a defending NA"
CAP="$RUNDIR/dad.pcap"; capture $T-a eth0 "icmp6" "$CAP"
# solicited-node multicast of 2001:db8:a::1 is ff02::1:ff00:1 (MAC 33:33:ff:00:00:01)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='33:33:ff:00:00:01')/IPv6(src='::',dst='ff02::1:ff00:1')/ICMPv6ND_NS(tgt='2001:db8:a::1'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "teraplane sent a Neighbor Advertisement defending 2001:db8:a::1" "$CAP" "neighbor advertisement, tgt is 2001:db8:a::1"
pcap_has "the defending NA went to all-nodes ff02::1 (the querier has no source yet)" "$CAP" "> ff02::1:"

section "...and the unspecified (::) source is NOT learned as a neighbor"
expect_noshow "no :: neighbor was installed" "$SOCK" "^::[^0-9a-f]|::[[:space:]]" -- show neighbors

section "a DAD probe for an address the router does NOT own draws nothing"
CAP2="$RUNDIR/dad2.pcap"; capture $T-a eth0 "icmp6" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='33:33:ff:00:00:99')/IPv6(src='::',dst='ff02::1:ff00:99')/ICMPv6ND_NS(tgt='2001:db8:a::99'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no NA for the unowned address 2001:db8:a::99" "$CAP2" "tgt is 2001:db8:a::99"

section "ordinary ND still works (the router is reachable)"
expect_ping6 "hostA still reaches the router 2001:db8:a::1" $T-a 2001:db8:a::1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
