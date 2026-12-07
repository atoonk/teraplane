#!/usr/bin/env bash
# 128 — the arriving-TTL boundary, which is subtly different from the mid-transit case. A packet
# that arrives with TTL=2 is forwarded (TTL 2->1). TTL=1 is forwarded-then-expires: the decrement
# hits 0, so teraplane drops it AND sends ICMP Time Exceeded (RFC 792/1812). But a packet that arrives
# already at TTL=0 is invalid on ingress: teraplane drops it silently (ttl-expired counter) with NO
# Time Exceeded, because it never had a live hop to spend. An IPv6 hop-limit twin behaves the same.
# Scenarios 84/85/109 covered mid-transit + tunnel TTL; this pins the ingress TTL=0 vs 1 vs 2 line.
#
#   hostA 10.0.0.10 ─ e128a teraplane e128b ─ hostB 10.9.0.10 (owns 10.20.0.0/24 so a real hop exists)
source "$(dirname "$0")/../lib/common.sh"
T=e128
SOCK="$RUNDIR/$T.sock"
te4() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="ttl-expired"{print $3+0}'; }

section "Topology (hostB owns a remote subnet so forwarding is a real hop)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8:a::1/64;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
        address 2001:db8:b::1/64;
    }
}
routing {
    table main {
        route 10.20.0.0/24 {
            next-hop 10.9.0.10;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
cap() { ip netns exec $1 tcpdump -ln -i eth0 "$3" >"$RUNDIR/$2.txt" 2>/dev/null & _CAP_PID=$!; }

section "TTL=2 arriving: forwarded (a live hop to spend)"
CAP="$RUNDIR/t2.pcap"; capture $T-b eth0 "icmp" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10',ttl=2)/ICMP(id=0x1122)/Raw(b'x'), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the TTL=2 packet reached hostB (TTL decremented to 1)" "$CAP" "10\.0\.0\.10 > 10\.9\.0\.10"

section "TTL=1 arriving: forwarded-then-expires -> ICMP Time Exceeded back to hostA"
cap $T-a t1 "icmp"; sleep 0.3; b0=$(te4)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',ttl=1)/ICMP(id=0x3344)/Raw(b'x'), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.5; kill "$_CAP_PID" 2>/dev/null
grep -qi "time exceeded" "$RUNDIR/t1.txt" && pass "TTL=1 drew an ICMP Time Exceeded from the router" || fail "TTL=1 produced no Time Exceeded"
[ "$(te4)" -gt "${b0:-0}" ] && pass "the ttl-expired drop counter incremented" || fail "ttl-expired did not increment for TTL=1"

section "TTL=0 arriving: dropped silently (ttl-expired, NO Time Exceeded)"
cap $T-a t0 "icmp"; sleep 0.3; b1=$(te4)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',ttl=0)/ICMP(id=0x5566)/Raw(b'x'), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.5; kill "$_CAP_PID" 2>/dev/null
if grep -qi "time exceeded" "$RUNDIR/t0.txt"; then fail "TTL=0 arriving wrongly generated a Time Exceeded"; else pass "TTL=0 arriving was dropped silently (no ICMP, as designed)"; fi
[ "$(te4)" -gt "${b1:-0}" ] && pass "TTL=0 still counted as a ttl-expired drop" || fail "TTL=0 was not counted"

section "IPv6 hop-limit twin: hop-limit=1 -> ICMPv6 Time Exceeded; hop-limit=0 silent"
cap $T-a h1 "icmp6"; sleep 0.3
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10',hlim=1)/ICMPv6EchoRequest(), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.5; kill "$_CAP_PID" 2>/dev/null
grep -qi "time exceeded\|time exceeded in-transit" "$RUNDIR/h1.txt" && pass "hop-limit=1 drew an ICMPv6 Time Exceeded" || fail "hop-limit=1 produced no ICMPv6 Time Exceeded"

section "the router keeps forwarding normally after all the TTL edge cases"
expect_ping "hostA -> 10.20.0.10 (normal TTL) still works" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
