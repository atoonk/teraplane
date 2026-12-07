#!/usr/bin/env bash
# 09 — the sensitive fragment / MTU edge cases. A small egress MTU forces
# PMTUD: a routed oversize DF packet must yield ICMP Frag Needed (v4) / Packet
# Too Big (v6) back to the sender; and a port-based ACL must not be bypassable by
# fragmentation (the first fragment carries the L4 header and is dropped, so the
# datagram never reassembles at the far end).
#
#   hostA 10.0.6.10 / 2001:db8:6::10 ─ e09a (ingress-acl guard) teraplane e09b (MTU 1280) ─ hostB 10.0.7.10 / 2001:db8:7::10
source "$(dirname "$0")/../lib/common.sh"
T=e09
SOCK="$RUNDIR/$T.sock"
DIR="$(cd "$(dirname "$0")" && pwd)"

section "Topology (egress MTU clamped to 1280)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.6.10/24 dev eth0
innns $T-a ip -6 addr add 2001:db8:6::10/64 dev eth0 nodad
innns $T-a ip route add default via 10.0.6.1
innns $T-a ip -6 route add default via 2001:db8:6::1
innns $T-b ip addr add 10.0.7.10/24 dev eth0
innns $T-b ip -6 addr add 2001:db8:7::10/64 dev eth0 nodad
innns $T-b ip route add default via 10.0.7.1
innns $T-b ip -6 route add default via 2001:db8:7::1
# don't let the hosts' own stacks pre-clamp: keep host MTUs at 1500 so teraplane is
# the one that must signal PMTUD.

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.6.1/24; address 2001:db8:6::1/64; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.7.1/24; address 2001:db8:7::1/64; mtu 1280; }
}
acl { filter guard { term drop-udp9999 { protocol udp; destination-port 9999; action deny; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# warm teraplane's neighbor for both hosts (hostB -> hostA enters unfiltered)
_ping $T-b "" 10.0.6.10 >/dev/null 2>&1; _ping $T-b -6 2001:db8:6::10 >/dev/null 2>&1

section "IPv4 PMTUD: oversize + DF -> ICMP Frag Needed (mtu 1280)"
CAP="$RUNDIR/a4.pcap"; capture $T-a eth0 "icmp" "$CAP"
OUT=$(innns $T-a ping -M do -s 1400 -c1 -W2 10.0.7.10 2>&1)
stop_capture
echo "$OUT" | grep -qiE "frag needed|message too long|mtu ?= ?1280" && pass "ping -M do reports frag-needed/mtu=1280" || fail "ping did not report PMTUD: $OUT"
pcap_has "wire shows ICMP need-to-frag from the gateway"  "$CAP" "need to frag|unreachable - need"
pcap_has "the Frag Needed advertises mtu 1280"            "$CAP" "mtu 1280"

section "IPv6 PMTUD: oversize -> ICMPv6 Packet Too Big (mtu 1280)"
CAP6="$RUNDIR/a6.pcap"; capture $T-a eth0 "icmp6" "$CAP6"
OUT6=$(innns $T-a ping -6 -M do -s 1400 -c1 -W2 2001:db8:7::10 2>&1)
stop_capture
echo "$OUT6" | grep -qiE "too big|message too long|mtu ?= ?1280" && pass "ping6 -M do reports packet-too-big/mtu=1280" || fail "ping6 did not report PMTUD: $OUT6"
pcap_has "wire shows ICMPv6 packet too big"  "$CAP6" "packet too big"
pcap_has "the Packet Too Big advertises mtu 1280" "$CAP6" "mtu 1280"

section "Under-MTU traffic passes normally"
expect_ping  "small v4 ping still routes"  $T-a 10.0.7.10
expect_ping6 "small v6 ping still routes"  $T-a 2001:db8:7::10

section "Fragmentation cannot bypass a port ACL (first fragment carries L4)"
b=$(acl_hits "$SOCK" drop-udp9999)
# fragmented UDP to the blocked port: first fragment has the UDP header
innns $T-a python3 -c "from scapy.all import *
send(fragment(IP(dst='10.0.7.10')/UDP(dport=9999)/Raw(b'X'*400), fragsize=64), verbose=0)"
expect_acl_hit "the first fragment (with L4 header) hits drop-udp9999" "$SOCK" drop-udp9999 "$b"
CAPB="$RUNDIR/b.pcap"; capture $T-b eth0 "udp port 9999" "$CAPB"
innns $T-a python3 -c "from scapy.all import *
send(fragment(IP(dst='10.0.7.10')/UDP(dport=9999)/Raw(b'X'*400), fragsize=64), verbose=0)"
stop_capture
pcap_lacks "the blocked datagram never reassembles at hostB" "$CAPB" "> 10\.0\.7\.10\.9999"

section "A non-first fragment is accounted (FragNoL4), not port-matched"
# an unfiltered fragmented UDP passes; its non-first fragments have no L4 header
CAPB2="$RUNDIR/b2.pcap"; capture $T-b eth0 "ip" "$CAPB2"
innns $T-a python3 -c "from scapy.all import *
send(fragment(IP(dst='10.0.7.10')/UDP(dport=8888)/Raw(b'Y'*400), fragsize=64), verbose=0)"
stop_capture
pcap_has "unfiltered fragmented UDP reaches hostB" "$CAPB2" "10\.0\.7\.10"

section "show counters reflects the PMTUD drops"
expect_show "counters show a too-big / mtu drop reason" "$SOCK" "mtu|too.big|frag" -- show counters
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi

finish
