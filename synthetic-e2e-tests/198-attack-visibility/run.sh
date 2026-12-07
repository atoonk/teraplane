#!/usr/bin/env bash
# 198 — attacks are VISIBLE, not silent. A mixed barrage (bad checksums, bogus versions, a tiny-
# fragment tcp-flags evasion, ACL-denied traffic, and no-route probes) each lands on its OWN named
# drop counter, so an operator can see WHAT is being thrown at the box from `show counters` rather
# than a single opaque "drop" bucket. This pins the observability of the defenses the round has been
# exercising - the drop taxonomy is granular enough to diagnose an attack in progress.
#
#   hostA 10.0.0.10 ─ e198a (ingress-acl guard) teraplane e198b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e198
SOCK="$RUNDIR/$T.sock"
ctr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v k="$1" '$1=="drop" && $2==k{print $3+0}'; }

section "Topology (a filter that denies telnet and a tcp-flags SYN term)"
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
        term no-telnet { protocol tcp; destination-port 23; action deny; }
        term no-syn22  { protocol tcp; destination-port 22; tcp-flags "syn,!ack"; action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "throw a mixed attack barrage at the box"
innns $T-a python3 -c "
from scapy.all import *
M='$IMAC'
sendp([Ether(dst=M)/IP(dst='10.9.0.10',chksum=0xdead)/UDP(dport=9)/Raw(b'A'*20)]*5, iface='eth0', verbose=0)   # bad checksum
sendp([Ether(dst=M)/IP(version=7,dst='10.9.0.10')/UDP(dport=9)/Raw(b'B'*20)]*5, iface='eth0', verbose=0)         # bad version
sendp([Ether(dst=M)/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=23,flags='S')]*5, iface='eth0', verbose=0)  # acl-deny (telnet)
pkt=IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=22,flags='S',seq=1)/Raw(b'x'*8)
for f in fragment(pkt, fragsize=8): sendp(Ether(dst=M)/f, iface='eth0', count=2, verbose=0)                       # tiny-fragment evasion
sendp([Ether(dst=M)/IP(src='10.0.0.10',dst='198.18.9.9')/ICMP()]*5, iface='eth0', verbose=0)                     # no-route
" 2>/dev/null
sleep 0.6

section "each attack is visible on its own drop counter (diagnosable from show counters)"
for spec in "bad-checksum:corrupt IP checksums" "bad-version:bogus IP versions" "acl-deny:the ACL-blocked telnet" "tiny-fragment:the RFC 1858 tiny-fragment evasion" "no-route:the no-route probes"; do
	name=${spec%%:*}; desc=${spec#*:}
	[ "$(ctr $name)" -gt 0 ] && pass "'$name' counter shows $desc ($(ctr $name))" || fail "'$name' counter did not record the attack"
done

section "the box is healthy and forwarding after the barrage"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
