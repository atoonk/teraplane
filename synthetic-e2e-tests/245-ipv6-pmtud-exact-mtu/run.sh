#!/usr/bin/env bash
# 245 — IPv6 PMTUD exactness. When a routed IPv6 packet exceeds the egress link MTU, teraplane must return an
# ICMPv6 Packet Too Big carrying the EXACT next-hop MTU (RFC 8201) so the sender can size its path MTU
# correctly - a wrong or rounded value breaks PMTUD. This routes an oversize packet toward a small-MTU
# egress and checks the Packet Too Big reports precisely that MTU, and that a packet at the MTU passes.
#
#   hostA 2001:db8:a::10 ─ e245a teraplane e245b(mtu 1400) ─ nextB 2001:db8:b::2   [2001:db8:20::/64 via nextB]
source "$(dirname "$0")/../lib/common.sh"
T=e245
SOCK="$RUNDIR/$T.sock"

section "Topology (a 1400-MTU egress)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
# the ingress link must be wide enough to carry an oversize packet TO teraplane, so it can be too big for the
# 1400-MTU egress; keep the egress at 1400
ip link set ${T}a mtu 1600; innns $T-a ip link set eth0 mtu 1600
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::2/64 dev eth0; innns $T-b ip -6 route add default via 2001:db8:b::1
MB=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; mtu 1600; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; mtu 1400; }
}
routing {
    table main {
        route 2001:db8:20::/64 { next-hop 2001:db8:b::2; }
    }
    neighbor 2001:db8:b::2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "an oversize packet draws an ICMPv6 Packet Too Big with the EXACT egress MTU (1400)"
CAP="$RUNDIR/a.pcap"
ip netns exec $T-a tcpdump -ln -Q in -i eth0 -w "$CAP" "icmp6" >/dev/null 2>&1 & QA=$!
sleep 0.3
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:20::5')/UDP(sport=1,dport=9)/Raw(b'Z'*1500)]*4, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
sleep 0.5; kill $QA 2>/dev/null; wait $QA 2>/dev/null
dump=$(tcpdump -nvr "$CAP" 2>/dev/null)
echo "$dump" | grep -qiE "packet too big" && pass "an ICMPv6 Packet Too Big was returned" || fail "no Packet Too Big for the oversize packet"
if echo "$dump" | grep -qiE "mtu 1400"; then pass "the Packet Too Big reports the EXACT egress MTU (1400)"; else info "$(echo "$dump" | grep -i 'too big' | head -1)"; fail "the reported MTU is wrong (want 1400)"; fi

section "a packet within the MTU passes through cleanly (no PTB)"
CAP2="$RUNDIR/b.pcap"; capture $T-b eth0 "ip6" "$CAP2"
# well under 1400: IPv6(40) + UDP(8) + 1300 payload = 1348
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:20::5')/UDP(sport=1,dport=9)/Raw(b'Y'*1300)]*3, iface='eth0', inter=0.05, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
[ "$(tcpdump -nr "$CAP2" 2>/dev/null | grep -cE "2001:db8:a::10.* > 2001:db8:20::5")" -ge 1 ] && pass "a within-MTU packet forwards through the small-MTU egress" || fail "a within-MTU packet did not forward"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
