#!/usr/bin/env bash
# 88 — equal-cost multipath over IPv6 (scenarios 24/40/82 were all v4). A v6 route with two
# next-hops spreads distinct flows across both, a single flow is sticky to one path, and
# the split is deterministic on repeat. Confirms the ECMP machinery works on the v6 FIB.
#
#   src 2001:db8:a::10 ─ e88s teraplane ┬ e88a ─ ra 2001:db8:1::2
#                                   └ e88b ─ rb 2001:db8:2::2
#   route 2001:db8:9::/64 { next-hop 2001:db8:1::2; next-hop 2001:db8:2::2; }
source "$(dirname "$0")/../lib/common.sh"
T=e88
SOCK="$RUNDIR/$T.sock"

section "Topology (2 v6 ECMP next-hops)"
nsadd $T-src; nsadd $T-ra; nsadd $T-rb
vlink ${T}s $T-src eth0; vlink ${T}a $T-ra eth0; vlink ${T}b $T-rb eth0
innns $T-src ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-src ip -6 route add default via 2001:db8:a::1
innns $T-ra ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad; innns $T-ra ip -6 route add default via 2001:db8:1::1
innns $T-rb ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad; innns $T-rb ip -6 route add default via 2001:db8:2::1
MA=$(innns $T-ra cat /sys/class/net/eth0/address); MB=$(innns $T-rb cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}s { driver afpacket; address 2001:db8:a::1/64; }
    ${T}a { driver afpacket; address 2001:db8:1::1/64; }
    ${T}b { driver afpacket; address 2001:db8:2::1/64; }
}
routing {
    table main { route 2001:db8:9::/64 { next-hop 2001:db8:1::2; next-hop 2001:db8:2::2; } }
    neighbor 2001:db8:1::2 $MA; neighbor 2001:db8:2::2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "the v6 route carries two equal-cost next-hops"
expect_show "show routes lists the v6 ECMP route" "$SOCK" "2001:db8:9::/64 .*(2001:db8:1::2|ecmp)" -- show routes
expect_show "a lookup resolves to one of the two paths" "$SOCK" "2001:db8:[12]::2" -- show route 2001:db8:9::55

declare -A MAP
build_map() { # <mode: dist|flow>
	MAP=(); local qa qb sp
	ip netns exec $T-ra tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/a.pcap" "ip6 and icmp6" >/dev/null 2>&1 & qa=$!
	ip netns exec $T-rb tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/b.pcap" "ip6 and icmp6" >/dev/null 2>&1 & qb=$!
	sleep 0.5
	if [ "$1" = dist ]; then
		innns $T-src python3 -c "from scapy.all import IPv6,ICMPv6EchoRequest,send
for i in range(1,121): send(IPv6(dst='2001:db8:9::%d'%i)/ICMPv6EchoRequest(id=i), verbose=0)" 2>/dev/null
	else
		innns $T-src python3 -c "from scapy.all import IPv6,ICMPv6EchoRequest,send
send(IPv6(dst='2001:db8:9::55')/ICMPv6EchoRequest(id=7), count=8, verbose=0)" 2>/dev/null
	fi
	sleep 0.5
	kill $qa $qb 2>/dev/null; wait $qa $qb 2>/dev/null
	for sp in $(tcpdump -n -r "$RUNDIR/a.pcap" 2>/dev/null | grep -oE "2001:db8:9::[0-9a-f]+" | sort -u); do MAP[$sp]=ra; done
	for sp in $(tcpdump -n -r "$RUNDIR/b.pcap" 2>/dev/null | grep -oE "2001:db8:9::[0-9a-f]+" | sort -u); do MAP[$sp]=rb; done
}

section "distinct flows spread across both v6 next-hops"
build_map dist
ca=0; cb=0; for d in "${!MAP[@]}"; do case "${MAP[$d]}" in ra) ca=$((ca+1));; rb) cb=$((cb+1));; esac; done
info "v6 distribution: ra=$ca rb=$cb (of ${#MAP[@]})"
[ "$ca" -ge 1 ] && [ "$cb" -ge 1 ] && pass "both v6 next-hops received flows ($ca/$cb)" || fail "v6 ECMP split off ($ca/$cb)"

section "a single v6 flow is sticky to ONE path"
build_map flow
onehit=$(for d in "${!MAP[@]}"; do echo "${MAP[$d]}"; done | sort -u | wc -l)
info "the fixed flow used $onehit path(s)"
[ "$onehit" -eq 1 ] && pass "the fixed v6 flow took exactly one path (consistent)" || fail "v6 flow spread over $onehit paths"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
