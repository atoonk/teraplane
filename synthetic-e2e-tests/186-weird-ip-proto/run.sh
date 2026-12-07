#!/usr/bin/env bash
# 186 — a forwarding plane routes by IP destination, not by transport protocol, so it forwards ANY
# IP protocol number - not just TCP/UDP/ICMP. Unusual protocols (OSPF 89, SCTP 132, the experimental
# 253/254) transit fine, and an ACL that matches on a numeric protocol is the way to filter them.
# This pins that teraplane is protocol-agnostic for transit and that protocol-number ACL matching works,
# so an operator can permit/deny exotic protocols explicitly rather than have them silently dropped.
#
#   hostA 10.0.0.10 ─ e186a (ingress-acl guard) teraplane e186b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e186
SOCK="$RUNDIR/$T.sock"

section "Topology (an ACL that denies one exotic protocol, permits the rest)"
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
        term block-253 { protocol 253; count blk-253; action deny; }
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

section "exotic IP protocols are forwarded on L3 (proto-agnostic routing)"
# NOTE: avoid protocol numbers the host kernel special-cases on a veth (e.g. 132/SCTP, 50-51/IPsec,
# 47/GRE) — the kernel module, not teraplane, would intercept them in this netns rig. 89/143/254 are clean.
for pr in "89:OSPF" "143:unassigned" "254:experimental"; do
	num=${pr%%:*}; name=${pr#*:}
	CAP="$RUNDIR/$num.pcap"; capture $T-b eth0 "ip proto $num" "$CAP"
	innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',proto=$num)/Raw(b'x'*20), iface='eth0', count=3, verbose=0)" 2>/dev/null
	sleep 0.3; stop_capture
	pcap_has "protocol $num ($name) is forwarded to hostB" "$CAP" "10\.0\.0\.10 > 10\.9\.0\.10"
done

section "the ACL numeric-protocol term blocks the chosen protocol (253)"
h0=$(acl_hits "$SOCK" block-253)
CAP="$RUNDIR/253.pcap"; capture $T-b eth0 "ip proto 253" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',proto=253)/Raw(b'x'*20), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_lacks "protocol 253 was blocked by the ACL" "$CAP" "10\.0\.0\.10 > 10\.9\.0\.10"
[ "$(acl_hits "$SOCK" block-253)" -gt "${h0:-0}" ] && pass "the numeric-protocol ACL term fired on proto 253" || fail "the block-253 term did not fire"

section "sanity"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
