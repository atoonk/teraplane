#!/usr/bin/env bash
# 442 — path MTU discovery from a jumbo ingress into a 1500 egress. A 9000-byte packet arriving on the
# 9216 side and leaving on the 1500 side must draw ICMP Fragmentation Needed naming 1500 (v4, DF set)
# or Packet Too Big 1500 (v6), the sender's kernel caches that path MTU and converges, and a DF-clear
# v4 jumbo is dropped as frag-not-implemented with NO ICMP (v1 does not fragment; documented). A GRE
# tunnel configured at mtu 9192 (the 9216 underlay minus the 24-byte encap; a tunnel's MTU is its own
# knob and does not follow the underlay) carries a 9000-byte inner packet whole and advertises 9192
# for an inner packet that does not fit.
#
#   hostA 10.0.0.10 (9216) ─ e442a teraplane e442b ─ hostB 10.9.0.10 (1500)
#                            e442u (9216) ═ GRE ═ kernel peer 192.168.44.2, inner 10.1.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e442
SOCK="$RUNDIR/$T.sock"
dropc() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v r="$1" '$1=="drop" && $2==r {print $3}'; }

section "Topology (9216 ingress, 1500 egress, GRE over a 9216 underlay)"
nsadd $T-a; nsadd $T-b; nsadd $T-l
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}u $T-l eth0
ip link set ${T}a mtu 9216; ip link set ${T}u mtu 9216
innns $T-a ip link set eth0 mtu 9216; innns $T-l ip link set eth0 mtu 9216
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:442:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:442:a::1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip -6 addr add 2001:db8:442:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:442:b::1
innns $T-l ip addr add 192.168.44.2/24 dev eth0
innns $T-l ip tunnel add gre1 mode gre local 192.168.44.2 remote 192.168.44.1 ttl 64
innns $T-l ip addr add 10.1.0.1/24 dev gre1; innns $T-l ip link set gre1 mtu 9192 up
innns $T-l ip route add 10.0.0.0/24 dev gre1
cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:442:a::1/64; mtu 9216; }
    ${T}b { driver afpacket; address 10.9.0.1/24; address 2001:db8:442:b::1/64; mtu 1500; }
    ${T}u { driver afpacket; address 192.168.44.1/24; mtu 9216; }
    gre0  { tunnel { source 192.168.44.1; destination 192.168.44.2; } mtu 9192; }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.0.0.10 >/dev/null 2>&1
innns $T-a ping -6 -c1 -W1 2001:db8:442:b::10 >/dev/null 2>&1; innns $T-l ping -c1 -W1 192.168.44.1 >/dev/null 2>&1

section "v4: a 9000-byte DF packet into the 1500 egress draws Frag Needed naming 1500"
CAP="$RUNDIR/v4.pcap"; capture $T-a eth0 "icmp" "$CAP"
OUT=$(innns $T-a ping -M do -s 8972 -c2 -i0.3 -W2 10.9.0.10 2>&1); sleep 0.3; stop_capture
pcap_has "hostA receives ICMP Fragmentation Needed with mtu 1500" "$CAP" "unreachable - need to frag \(mtu 1500\)"
pcap_lacks "the 9000-byte packet was not echoed (it never crossed)" "$CAP" "10\.9\.0\.10 > 10\.0\.0\.10: ICMP echo reply"
PM=$(innns $T-a ip route get 10.9.0.10 | grep -oE "mtu [0-9]+" | head -1)
info "hostA's path cache for 10.9.0.10: ${PM:-<none>}"
[ "$PM" = "mtu 1500" ] && pass "hostA cached path MTU 1500 (PMTUD converged)" || fail "no cached path mtu 1500: ${PM:-none}"
expect_ok "a 1472-byte DF ping then crosses at the discovered MTU" innns $T-a ping -M do -s 1472 -c2 -i0.3 -W2 10.9.0.10
expect_ok "the reverse 1500 -> 9216 direction is unaffected" innns $T-b ping -M do -s 1472 -c2 -i0.3 -W2 10.0.0.10

section "v6: a 9000-byte packet into the 1500 egress draws Packet Too Big 1500"
CAP6="$RUNDIR/v6.pcap"; capture $T-a eth0 "icmp6" "$CAP6"
innns $T-a ping -6 -M do -s 8952 -c2 -i0.3 -W2 2001:db8:442:b::10 >/dev/null 2>&1; sleep 0.3; stop_capture
pcap_has "hostA receives ICMPv6 Packet Too Big mtu 1500" "$CAP6" "packet too big, mtu 1500"
PM6=$(innns $T-a ip -6 route get 2001:db8:442:b::10 | grep -oE "mtu [0-9]+" | head -1)
[ "$PM6" = "mtu 1500" ] && pass "hostA cached v6 path MTU 1500" || fail "no cached v6 path mtu 1500: ${PM6:-none}"
expect_ok "a 1452-byte DF v6 ping then crosses" innns $T-a ping -6 -M do -s 1452 -c2 -i0.3 -W2 2001:db8:442:b::10

section "v4 DF clear: a 9000-byte packet is dropped as frag-not-implemented, no ICMP (v1 does not fragment)"
b_frag=$(dropc frag-not-implemented); b_frag=${b_frag:-0}
CAPA="$RUNDIR/dfclear_a.pcap"; CAPB="$RUNDIR/dfclear_b.pcap"
ip netns exec $T-a tcpdump -i eth0 -n --immediate-mode -w "$CAPA" "icmp" >/dev/null 2>&1 & QA=$!; _PIDS+=("$QA")
ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$CAPB" "udp"  >/dev/null 2>&1 & QB=$!; _PIDS+=("$QB")
sleep 0.5
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.9.0.10',flags=0)/UDP(sport=7,dport=9)/Raw(load='x'*8900), count=3, verbose=0)" 2>/dev/null
sleep 0.4; kill $QA $QB 2>/dev/null; wait $QA $QB 2>/dev/null
a_frag=$(dropc frag-not-implemented); a_frag=${a_frag:-0}
info "frag-not-implemented drops: $b_frag -> $a_frag"
[ "$a_frag" -ge $((b_frag + 3)) ] && pass "three DF-clear jumbos counted as frag-not-implemented" || fail "frag-not-implemented did not count the drops ($b_frag -> $a_frag)"
pcap_lacks "nothing of the DF-clear jumbo reached hostB (no fragments, no truncation)" "$CAPB" "10\.0\.0\.10\.7 > 10\.9\.0\.10\.9"
if tcpdump -n -r "$CAPA" 2>/dev/null | grep -qiE "unreachable|frag|need"; then fail "an ICMP error was sent for a DF-clear drop"; else pass "no ICMP error for the DF-clear drop (silent, as documented)"; fi

section "GRE on a 9216 underlay carries a 9000-byte inner packet whole"
expect_ok "a 9000-byte DF ping through the tunnel (inner 9000 + 24 encap fits the 9216 underlay)" innns $T-a ping -M do -s 8972 -c3 -i0.2 -W2 10.1.0.1
CAPU="$RUNDIR/gre.pcap"; capture $T-l eth0 "proto gre" "$CAPU"
innns $T-a ping -M do -s 8972 -c2 -i0.3 -W2 10.1.0.1 >/dev/null 2>&1; sleep 0.3; stop_capture
GL=$(tcpdump -n -e -r "$CAPU" 2>/dev/null | grep "GREv0" | grep -oE "length [0-9]+:" | sort | uniq -c | tr -s " " | tr "\n" ";")
info "GRE frames on the underlay by length: $GL"
tcpdump -n -e -r "$CAPU" 2>/dev/null | grep "10.0.0.10 > 10.1.0.1" | grep -q "length 9038:" && pass "the request is one 9038-byte GRE frame on the underlay (9000 inner + 24 encap + 14)" || fail "no 9038-byte GRE frame on the underlay: $GL"
CAPG="$RUNDIR/gre-pmtu.pcap"; capture $T-a eth0 "icmp" "$CAPG"
innns $T-a ping -M do -s 9180 -c2 -i0.3 -W2 10.1.0.1 >/dev/null 2>&1; sleep 0.3; stop_capture
pcap_has "an inner packet past the tunnel MTU draws Frag Needed naming the tunnel's 9192" "$CAPG" "need to frag \(mtu 9192\)"

section "counters"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
