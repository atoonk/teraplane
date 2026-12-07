#!/usr/bin/env bash
# 205 — IPv6 Type-0 Routing Header (RH0), deprecated by RFC 5095 because a host that processed it could
# be used to bounce/amplify traffic between two addresses (source routing). A forwarding plane must
# route on the packet's DESTINATION address and never act on the routing header - it is not the segment
# endpoint. This sends an RH0 packet whose IP destination is hostB but whose routing segment points at
# hostC, and confirms teraplane NEVER delivers it to hostC (the segment). teraplane walks extension headers only
# to locate L4, so it cannot be turned into an RH0 amplifier: a header carrying pending segments
# (segleft>0) is discarded, while a benign one (segleft=0) is forwarded transparently on the destination.
#
#   hostA 2001:db8:a::10 ─ e205a teraplane e205b ─ hostB 2001:db8:b::10
#                                    teraplane e205c ─ hostC 2001:db8:c::10 (the RH0 segment target)
source "$(dirname "$0")/../lib/common.sh"
T=e205
SOCK="$RUNDIR/$T.sock"

section "Topology (three IPv6 segments off one router)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0; innns $T-b ip -6 route add default via 2001:db8:b::1
innns $T-c ip -6 addr add 2001:db8:c::10/64 dev eth0; innns $T-c ip -6 route add default via 2001:db8:c::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
    ${T}c { driver afpacket; address 2001:db8:c::1/64; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1
# Baseline reachability to BOTH hostB and hostC. This also guarantees teraplane has resolved ND for both
# downstream neighbors, which is what makes the security test meaningful: if teraplane DID source-route the
# RH0 to hostC, the packet WOULD reach it (ND is warm), so hostC receiving nothing is real evidence.
expect_ping6 "baseline: hostA -> hostB reachable (and hostB ND resolved)" $T-a 2001:db8:b::10
expect_ping6 "baseline: hostA -> hostC reachable (and hostC ND resolved)" $T-a 2001:db8:c::10
IMAC=$(cat /sys/class/net/${T}a/address)

# NOTE on filters: a BPF `udp port N` primitive does NOT match an IPv6 packet whose UDP header sits
# behind an extension header (BPF does not walk the ext-header chain), so these captures filter broadly
# on `ip6` and grep the address pair, which matches regardless of ext headers.

section "the amplification vector: an RH0 with segments-left is forwarded on its DESTINATION, never to the segment"
# IP destination hostB, routing segment points at hostC, segleft=1. A node that HONORED RH0 would bounce
# this to hostC - the amplification RFC 5095 deprecated. teraplane does not process routing headers, so it
# forwards on the destination (hostB) and the segment target (hostC) sees nothing.
CB="$RUNDIR/b.pcap"; CC="$RUNDIR/c.pcap"
ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" ip6 >/dev/null 2>&1 & QB=$!
ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" ip6 >/dev/null 2>&1 & QC=$!
sleep 0.4
innns $T-a python3 -c "
from scapy.all import *
p=Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrRouting(type=0,segleft=1,addresses=['2001:db8:c::10'])/UDP(sport=1,dport=4444)/Raw(b'rh0')
sendp([p]*5, iface='eth0', inter=0.05, verbose=0)
" 2>/dev/null
sleep 0.6; kill $QB $QC 2>/dev/null; wait $QB $QC 2>/dev/null
tob=$(tcpdump -nr "$CB" 2>/dev/null | grep -c "2001:db8:a::10 > 2001:db8:b::10")
toc=$(tcpdump -nr "$CC" 2>/dev/null | grep -c "2001:db8:a::10 > 2001:db8:c::10")
info "RH0-with-segments delivered to the destination hostB: $tob ; source-routed to the segment hostC: $toc"
[ "$tob" -ge 1 ] && pass "the RH0 packet was forwarded on its DESTINATION (hostB)" || fail "the RH0 packet did not reach hostB ($tob)"
[ "$toc" -eq 0 ] && pass "teraplane did NOT source-route it to hostC (RFC 5095 amplification immune)" || fail "teraplane SOURCE-ROUTED an RH0 packet to hostC ($toc)"

section "a Destination-Options extension header on transit traffic is forwarded transparently"
# dest-opt is processed only by the destination; a forwarder must pass it through (e.g. Mobile IPv6).
CBD="$RUNDIR/bd.pcap"; capture $T-b eth0 "ip6" "$CBD"
innns $T-a python3 -c "
from scapy.all import *
p=Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrDestOpt(options=[PadN(optlen=4)])/UDP(sport=1,dport=4444)/Raw(b'dopt')
sendp([p]*5, iface='eth0', inter=0.05, verbose=0)
" 2>/dev/null
sleep 0.6; stop_capture
tobd=$(tcpdump -nr "$CBD" 2>/dev/null | grep -c "2001:db8:a::10 > 2001:db8:b::10")
[ "$tobd" -ge 1 ] && pass "the dest-options transit packet was forwarded to hostB ($tobd)" || fail "the dest-options packet did not reach hostB ($tobd)"

section "the box is healthy"
expect_ping6 "ordinary IPv6 forwarding hostA -> hostB works" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
