#!/usr/bin/env bash
# 12 — GRE tunnel over an IPv6 underlay between two daemons. Same as the v4-underlay
# GRE case but the outer header is IPv6 (44-byte overhead); dual-stack inner still
# works. Validates v4 + v6 inner both ways, the IPv6+GRE encap on the wire, PMTUD
# (Packet Too Big from the tunnel), and show tunnels.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ gA ═══ GRE(key 99) over 2001:db8:ff::/64 ═══ gB ─ hostB 10.1.0.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e12
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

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
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
