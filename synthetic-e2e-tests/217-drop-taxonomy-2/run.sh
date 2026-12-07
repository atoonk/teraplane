#!/usr/bin/env bash
# 217 — drop taxonomy, part 2 (complements 198). Distinct malformed/limit conditions must each land on
# their OWN named drop counter so an operator can tell WHY packets are being dropped. This triggers a
# lying IP total-length (bad-length), a frame for an unconfigured VLAN (no-interface), an oversize routed
# packet (mtu-exceeded), and an expiring TTL (ttl-expired), and confirms four separate counters move -
# none hidden in a generic bucket.
#
#   hostA 10.0.0.10 ─ e217a teraplane e217b(mtu 600) ─ hostB 10.9.0.10   [10.20.0.0/24 via 10.9.0.10]
source "$(dirname "$0")/../lib/common.sh"
T=e217
SOCK="$RUNDIR/$T.sock"
ctr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v k="$1" '$1=="drop" && $2==k{print $3+0}'; }

section "Topology (a small-MTU egress and a route through it)"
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
    ${T}b { driver afpacket; address 10.9.0.1/24; mtu 600; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.10; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1   # resolve the next-hop so egress reaches the MTU check
IMAC=$(cat /sys/class/net/${T}a/address)
py() { innns $T-a python3 -c "from scapy.all import *
$1" 2>/dev/null; }

section "each malformed/limit condition lands on its own drop counter"
declare -A B; for k in bad-length no-interface mtu-exceeded ttl-expired; do B[$k]=$(ctr $k); done

# bad-length: IP total-length field claims far more than the packet actually contains
py "sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',len=9000)/UDP(dport=9)/Raw(b'x'*4)]*5, iface='eth0', inter=0.02, verbose=0)"
# no-interface: a VLAN-100-tagged frame, but no vlan-100 subinterface exists
py "sendp([Ether(dst='$IMAC')/Dot1Q(vlan=100)/IP(src='10.0.0.10',dst='10.9.0.10')/UDP(dport=9)/Raw(b'x'*4)]*5, iface='eth0', inter=0.02, verbose=0)"
# mtu-exceeded: a 1400-byte DF packet routed out the 600-MTU egress
py "sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.5',flags='DF')/UDP(dport=9)/Raw(b'x'*1400)]*5, iface='eth0', inter=0.02, verbose=0)"
# ttl-expired: a transit packet whose TTL reaches 0 at teraplane
py "sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.5',ttl=1)/UDP(dport=9)/Raw(b'x'*4)]*5, iface='eth0', inter=0.02, verbose=0)"
sleep 0.6

for spec in "bad-length:a lying IP total-length" "no-interface:a frame for an unconfigured VLAN" "mtu-exceeded:an oversize routed packet" "ttl-expired:an expiring TTL"; do
	k=${spec%%:*}; desc=${spec#*:}
	[ "$(ctr $k)" -gt "${B[$k]:-0}" ] && pass "'$k' counter recorded $desc ($(ctr $k))" || fail "'$k' did not increment for $desc"
done

section "the box is healthy and ordinary forwarding is unaffected"
expect_ping "hostA -> hostB still forwards" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
