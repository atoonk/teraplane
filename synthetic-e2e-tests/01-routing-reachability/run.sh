#!/usr/bin/env bash
# 01 — basic dual-stack routing: reachability, ARP + IPv6 ND on the wire,
# traceroute through the teraplane hop, and the negative no-route case.
#
#   hostA 10.1.0.10 / 2001:db8:1::10  ─ e01a ─ teraplane ─ e01b ─  hostB 10.2.0.10 / 2001:db8:2::10
#                   (gw .1.0.1/::1)                              (gw .2.0.1/::1)
source "$(dirname "$0")/../lib/common.sh"
T=e01
SOCK="$RUNDIR/$T.sock"

section "Topology (two hosts on different subnets, v4+v6)"
nsadd $T-ha
nsadd $T-hb
vlink ${T}a $T-ha eth0
vlink ${T}b $T-hb eth0
innns $T-ha ip addr add 10.1.0.10/24 dev eth0
innns $T-ha ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad
innns $T-ha ip route add default via 10.1.0.1
innns $T-ha ip -6 route add default via 2001:db8:1::1
innns $T-hb ip addr add 10.2.0.10/24 dev eth0
innns $T-hb ip -6 addr add 2001:db8:2::10/64 dev eth0 nodad
innns $T-hb ip route add default via 10.2.0.1
innns $T-hb ip -6 route add default via 2001:db8:2::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.1.0.1/24; address 2001:db8:1::1/64; }
    ${T}b { driver afpacket; address 10.2.0.1/24; address 2001:db8:2::1/64; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Reachability (v4 + v6)"
expect_ping  "hostA -> gateway (v4)"       $T-ha 10.1.0.1
expect_ping6 "hostA -> gateway (v6)"       $T-ha 2001:db8:1::1
expect_ping  "hostA -> hostB routed (v4)"  $T-ha 10.2.0.10
expect_ping6 "hostA -> hostB routed (v6)"  $T-ha 2001:db8:2::10
expect_ping  "hostB -> hostA routed (v4)"  $T-hb 10.1.0.10
expect_ping6 "hostB -> hostA routed (v6)"  $T-hb 2001:db8:1::10

section "Negative: unreachable destination has no route"
expect_noping  "hostA -> 10.9.9.9 (no route, v4)"        $T-ha 10.9.9.9
expect_noping6 "hostA -> 2001:db8:9::9 (no route, v6)"   $T-ha 2001:db8:9::9
expect_noshow  "show route 10.9.9.9 does not resolve"    "$SOCK" "RESOLVED.*true|via " -- show route 10.9.9.9

section "ARP + IPv6 ND on the wire (capture on hostA's link)"
CAP="$RUNDIR/ha.pcap"
innns $T-ha ip neigh flush all            # drop cached gateway MACs so a fresh
innns $T-ha ip -6 neigh flush all          # ARP/ND exchange happens under capture
capture $T-ha eth0 "arp or icmp6" "$CAP"
_ping $T-ha ""  10.1.0.1     >/dev/null 2>&1   # forces ARP for the gateway
_ping $T-ha -6  2001:db8:1::1 >/dev/null 2>&1  # forces ND for the gateway
stop_capture
pcap_has "ARP request for the gateway"  "$CAP" "Request who-has 10.1.0.1"
pcap_has "ARP reply from the gateway"   "$CAP" "Reply 10.1.0.1 is-at"
pcap_has "IPv6 neighbor solicitation"   "$CAP" "neighbor solicitation"
pcap_has "IPv6 neighbor advertisement"  "$CAP" "neighbor advertisement"

section "traceroute shows the teraplane hop (TTL / hop-limit decrement)"
TR=$(innns $T-ha traceroute -n -q1 -w1 -m4 10.2.0.10 2>/dev/null)
echo "$TR" | grep -qE "10\.1\.0\.1" && pass "traceroute v4: hop 1 is the gateway 10.1.0.1" || fail "traceroute v4 missing gateway hop: $TR"
echo "$TR" | grep -qE "10\.2\.0\.10" && pass "traceroute v4: reaches hostB" || fail "traceroute v4 did not reach hostB"
sleep 0.3   # the Time-Exceeded generator is a shared v4+v6 20/s bucket; let it refill
TR6=$(innns $T-ha traceroute -6 -n -q1 -w2 -m4 2001:db8:2::10 2>/dev/null)
echo "$TR6" | grep -qE "2001:db8:1::1" && pass "traceroute v6: hop 1 is the gateway" || fail "traceroute v6 missing gateway hop: $TR6"

section "show commands reflect the state"
expect_show "show neighbors has hostA (ARP)"        "$SOCK" "10.1.0.10" -- show neighbors
expect_show "show neighbors has hostB (ARP)"        "$SOCK" "10.2.0.10" -- show neighbors
expect_show "show neighbors has hostA (ND, v6)"     "$SOCK" "2001:db8:1::10" -- show neighbors
expect_show "show route 10.2.0.10 resolves via ${T}b" "$SOCK" "${T}b" -- show route 10.2.0.10
expect_show "show interfaces lists both ports"      "$SOCK" "${T}a" -- show interfaces
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi

finish
