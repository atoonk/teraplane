#!/usr/bin/env bash
# 214 — IPv6 Hop-by-Hop options header on transit traffic. HbH is the one extension header every node on
# the path examines, but a forwarding plane that is not the destination must still deliver the packet
# toward its destination (a PadN unknown option must not cause a drop, and a Router Alert option must not
# be swallowed for transit traffic that isn't addressed to the router). This forwards both through teraplane
# and confirms they reach hostB intact. (Broad `ip6` captures + address grep: a BPF `udp port` primitive
# does not match through an IPv6 extension-header chain.)
#
#   hostA 2001:db8:a::10 ─ e214a teraplane e214b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e214
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1
expect_ping6 "baseline: hostA -> hostB reachable" $T-a 2001:db8:b::10
IMAC=$(cat /sys/class/net/${T}a/address)

fwd6() { # <desc> <scapy-payload-after-Ether>
	local desc="$1" payload="$2" CAP="$RUNDIR/hb.pcap"
	capture $T-b eth0 "ip6" "$CAP"
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/$payload]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
	sleep 0.5; stop_capture
	local n; n=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "2001:db8:a::10 > 2001:db8:b::10")
	[ "$n" -ge 1 ] && pass "$desc forwarded to hostB ($n)" || fail "$desc did not reach hostB ($n)"
}

section "transit packets with a Hop-by-Hop header are forwarded on the destination"
fwd6 "HbH with a PadN (unknown) option" "IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrHopByHop(options=[PadN(optlen=2)])/UDP(sport=1,dport=4444)/Raw(b'hbh')"
fwd6 "HbH with a Router Alert option"   "IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrHopByHop(options=[RouterAlert()])/UDP(sport=1,dport=4444)/Raw(b'ra')"

section "the box is healthy"
expect_ping6 "ordinary IPv6 forwarding still works" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
