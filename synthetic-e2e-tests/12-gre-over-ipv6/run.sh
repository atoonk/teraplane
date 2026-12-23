#!/usr/bin/env bash
# 12 — GRE tunnel over an IPv6 underlay between two daemons. Same as the v4-underlay
# GRE case but the outer header is IPv6 (44-byte overhead); dual-stack inner still
# works. Validates v4 + v6 inner both ways, the IPv6+GRE encap on the wire, PMTUD
# (Packet Too Big from the tunnel), a ping of the far router's own addresses
# through the tunnel, and show tunnels.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ gA ═══ GRE(key 99) over 2001:db8:ff::/64 ═══ gB ─ hostB 10.1.0.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e12
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

# panics_zero <desc> <socket> : the panics row is listed only when there were
# some, so "none" is read off an answer that has the rx row, never off a query
# that failed.
panics_zero() {
	local c
	if c=$(rc "$2" show counters 2>&1) && echo "$c" | grep -qE "^rx +[0-9]+ pkts"; then
		if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "$1: panics nonzero"; else pass "$1: panics counter is zero"; fi
	else
		fail "$1: panics not read, show counters gave no answer"
	fi
}

section "Topology (two daemons, IPv6 underlay)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0
vlink ${T}hb $T-hb eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0
innns $T-ha ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad
innns $T-ha ip route add default via 10.0.0.1
innns $T-ha ip -6 route add default via 2001:db8:a::1
innns $T-hb ip addr add 10.1.0.10/24 dev eth0
innns $T-hb ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad
innns $T-hb ip route add default via 10.1.0.1
innns $T-hb ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}ua { driver afpacket; address 2001:db8:ff::1/64; }
    ${T}ha { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    gre0   { tunnel { source 2001:db8:ff::1; destination 2001:db8:ff::2; key 99; } mtu 1400; }
}
routing { table main {
    route 10.1.0.0/24     { tunnel gre0; }
    route 2001:db8:b::/64 { tunnel gre0; }
} }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub { driver afpacket; address 2001:db8:ff::2/64; }
    ${T}hb { driver afpacket; address 10.1.0.1/24; address 2001:db8:b::1/64; }
    gre0   { tunnel { source 2001:db8:ff::2; destination 2001:db8:ff::1; key 99; } mtu 1400; }
}
routing { table main {
    route 10.0.0.0/24     { tunnel gre0; }
    route 2001:db8:a::/64 { tunnel gre0; }
} }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "Dual-stack inner traffic over the IPv6 underlay"
expect_ping  "hostA -> hostB (v4 inner)"  $T-ha 10.1.0.10
expect_ping6 "hostA -> hostB (v6 inner)"  $T-ha 2001:db8:b::10
expect_ping  "hostB -> hostA (v4 return)" $T-hb 10.0.0.10
expect_ping6 "hostB -> hostA (v6 return)" $T-hb 2001:db8:a::10

section "A ping of the far router's own addresses through the tunnel"
# The request reaches the far router through gre0, which has no port. The echo
# reply used to be sent to the port of the interface the request arrived on,
# which panicked the worker (recovered, the batch lost): no reply, and the
# panics counter moved.
expect_ping  "hostA -> 10.1.0.1 (gB's own address, v4 inner) through the tunnel"      $T-ha 10.1.0.1
expect_ping6 "hostA -> 2001:db8:b::1 (gB's own address, v6 inner) through the tunnel" $T-ha 2001:db8:b::1
expect_ping  "hostB -> 10.0.0.1 (gA's own address, v4 inner) through the tunnel"      $T-hb 10.0.0.1
expect_ping6 "hostB -> 2001:db8:a::1 (gA's own address, v6 inner) through the tunnel" $T-hb 2001:db8:a::1
# what hostA reads on a reply: 63. The expected sum is 64 leaving gB (the
# tunnel takes one off every packet it encapsulates, a locally generated reply
# included, and the reply is written with one more) less gA's own hop; the lab
# sees only the 63. ping prints an IPv6 hop limit as ttl= or hlim=.
OUT=$(innns $T-ha ping -c1 -W2 10.1.0.1 2>&1)
echo "$OUT" | grep -q "ttl=63" && pass "hostA reads ttl=63 on the v4 reply" || fail "v4 reply ttl: $(echo "$OUT" | grep -oE 'ttl=[0-9]+' | head -1)"
OUT=$(innns $T-ha ping -6 -c1 -W2 2001:db8:b::1 2>&1)
echo "$OUT" | grep -qE "(ttl|hlim)=63" && pass "hostA reads hop limit 63 on the v6 reply" || fail "v6 reply hop limit: $(echo "$OUT" | grep -oE '(ttl|hlim)=[0-9]+' | head -1)"
panics_zero "gA after the pings through the tunnel" "$SA"
panics_zero "gB after the pings through the tunnel" "$SB"

section "On-wire: the underlay is IPv6 carrying GRE"
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "ip6 proto 47" "$CAP"
_ping $T-ha "" 10.1.0.10 >/dev/null 2>&1
_ping $T-ha -6 2001:db8:b::10 >/dev/null 2>&1
stop_capture
pcap_has "outer is IPv6 GRE between the endpoints" "$CAP" "2001:db8:ff::[12] > 2001:db8:ff::[12]: GREv0"
pcap_has "GRE key 0x63 (99) present"               "$CAP" "key=0x63|key=99"
pcap_has "inner v4 tenant carried"                 "$CAP" "10\.[01]\.0\.10 > 10\.[01]\.0\.10"

section "PMTUD across the IPv6-underlay tunnel"
OUT=$(innns $T-ha ping -M do -s 1500 -c1 -W2 10.1.0.10 2>&1)
echo "$OUT" | grep -qiE "frag needed|message too long|mtu ?= ?1[0-9]{3}" && pass "oversize DF inner triggers PMTUD" || fail "no PMTUD: $OUT"

section "show tunnels reflects the IPv6 endpoints"
expect_show "gA show tunnels lists gre0"                "$SA" "gre0" -- show tunnels
expect_show "gA show tunnels shows the v6 endpoints"    "$SA" "2001:db8:ff::1|2001:db8:ff::2" -- show tunnels
panics_zero "gA at the end" "$SA"

finish
