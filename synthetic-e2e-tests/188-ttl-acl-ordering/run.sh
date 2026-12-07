#!/usr/bin/env bash
# 188 — TTL and the ACL, in the right order (a Ptacek-Newsham insertion concern). The ingress ACL is
# evaluated when the packet arrives, BEFORE the TTL is decremented for forwarding. So a blocked flow
# is blocked regardless of its TTL - an attacker cannot slip a denied packet past the filter by
# giving it a low TTL, and the ACL's decision does not depend on whether the packet would later
# expire. A PERMITTED packet with TTL=1 is allowed by the ACL and then expires normally (Time
# Exceeded). This pins that the filter sees every packet, low-TTL or not.
#
#   hostA 10.0.0.10 ─ e188a (deny tcp/23) teraplane e188b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e188
SOCK="$RUNDIR/$T.sock"

section "Topology (deny TCP/23, permit the rest)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
acl {
    filter guard {
        term no-telnet { protocol tcp; destination-port 23; count blk; action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a denied flow is denied at any TTL (no low-TTL bypass)"
for ttl in 64 1; do
	h=$(acl_hits "$SOCK" no-telnet)
	CAP="$RUNDIR/t$ttl.pcap"; capture $T-b eth0 "tcp port 23" "$CAP"
	innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',ttl=$ttl)/TCP(sport=1,dport=23,flags='S'), iface='eth0', count=3, verbose=0)" 2>/dev/null
	sleep 0.3; stop_capture
	pcap_lacks "the TCP/23 (ttl=$ttl) did not reach hostB" "$CAP" "10\.9\.0\.10\.23"
	[ "$(acl_hits "$SOCK" no-telnet)" -gt "${h:-0}" ] && pass "the deny term fired on the ttl=$ttl packet (ACL runs before TTL)" || fail "the ACL did not evaluate the ttl=$ttl packet"
done

section "a PERMITTED packet with TTL=1 is allowed by the ACL, then expires (Time Exceeded)"
CAP="$RUNDIR/perm.pcap"; capture $T-a eth0 "icmp" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',ttl=1)/TCP(sport=1,dport=80,flags='S'), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the permitted low-TTL packet expired with a Time Exceeded (ACL allowed it, TTL dropped it)" "$CAP" "time exceeded"

section "sanity"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
