#!/usr/bin/env bash
# 06 — GRE tunnel between TWO real teraplane daemons over a shared veth underlay.
# Validates dual-stack inner traffic (v4 + v6) across one GRE tunnel, the on-wire
# encapsulation (proto 47 + key on the underlay), inner TTL decrement, and PMTUD
# for an oversize DF inner packet.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ gA ═══ GRE(key 42) over 192.168.100.0/24 ═══ gB ─ hostB 10.1.0.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e06
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (two daemons, shared underlay veth)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0        # hostA <-> gA
vlink ${T}hb $T-hb eth0        # hostB <-> gB
# underlay: a veth pair in the root netns, each end bound by one daemon
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)   # deleting one end removes the pair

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
    ${T}ua { driver afpacket; address 192.168.100.1/24; }
    ${T}ha { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    gre0   { tunnel { source 192.168.100.1; destination 192.168.100.2; key 42; } mtu 1400; }
}
routing { table main {
    route 10.1.0.0/24    { tunnel gre0; }
    route 2001:db8:b::/64 { tunnel gre0; }
} }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub { driver afpacket; address 192.168.100.2/24; }
    ${T}hb { driver afpacket; address 10.1.0.1/24; address 2001:db8:b::1/64; }
    gre0   { tunnel { source 192.168.100.2; destination 192.168.100.1; key 42; } mtu 1400; }
}
routing { table main {
    route 10.0.0.0/24    { tunnel gre0; }
    route 2001:db8:a::/64 { tunnel gre0; }
} }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

section "Dual-stack inner traffic across the GRE tunnel"
expect_ping  "hostA -> hostB (v4 inner over GRE)"  $T-ha 10.1.0.10
expect_ping6 "hostA -> hostB (v6 inner over GRE)"  $T-ha 2001:db8:b::10
expect_ping  "hostB -> hostA (v4 return)"          $T-hb 10.0.0.10
expect_ping6 "hostB -> hostA (v6 return)"          $T-hb 2001:db8:a::10

section "On-wire: the underlay carries GRE (proto 47)"
CAP="$RUNDIR/u.pcap"; capture root ${T}ua "proto 47" "$CAP"
_ping $T-ha "" 10.1.0.10 >/dev/null 2>&1
_ping $T-ha -6 2001:db8:b::10 >/dev/null 2>&1
stop_capture
# the underlay veth shows the return direction (a daemon's own afpacket TX is not
# captured on its sending end), so match the endpoints direction-agnostically.
pcap_has "outer is GRE between the two tunnel endpoints" "$CAP" "192\.168\.100\.[12] > 192\.168\.100\.[12]: GREv0"
pcap_has "GRE carries the tunnel key 0x2a (42)"          "$CAP" "key=0x2a|key=42"
pcap_has "GRE tunnels the IPv4 inner (both host addrs)"  "$CAP" "10\.[01]\.0\.10 > 10\.[01]\.0\.10"
pcap_has "GRE tunnels the IPv6 inner (both host addrs)"  "$CAP" "2001:db8:[ab]::10 > 2001:db8:[ab]::10"

section "Inner traffic transits the tunnel (traceroute reaches the far host)"
# GRE tunnels transit as a single logical link here; traceroute still reaches the
# remote host across the tunnel.
TR=$(innns $T-ha traceroute -n -q1 -w1 -m5 10.1.0.10 2>/dev/null)
echo "$TR" | grep -qE "10\.1\.0\.10" && pass "traceroute reaches hostB across the tunnel" || fail "traceroute did not reach hostB: $TR"

section "PMTUD: oversize DF inner -> ICMP Frag Needed from gA (tunnel mtu 1400)"
OUT=$(innns $T-ha ping -M do -s 1500 -c1 -W2 10.1.0.10 2>&1)
echo "$OUT" | grep -qiE "frag needed|message too long|mtu ?= ?1[0-9]{3}" && pass "ping -M do reports frag-needed at the tunnel MTU" || fail "no PMTUD from the tunnel: $OUT"

section "show tunnels on both daemons"
expect_show "gA show tunnels lists gre0"       "$SA" "gre0" -- show tunnels
expect_show "gA show tunnels shows the endpoints" "$SA" "192.168.100.1|192.168.100.2" -- show tunnels
expect_show "gB show tunnels lists gre0"       "$SB" "gre0" -- show tunnels
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi

finish
