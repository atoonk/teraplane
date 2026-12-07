#!/usr/bin/env bash
# 19 — isolated VPCs behind a shared NAT gateway (the flagship how-to). Two VPCs
# use the SAME overlapping subnet 172.31.0.0/24 with a host on the SAME IP; each is
# a separate VRF. Both masquerade to ONE shared public IP (table-scoped `in-table`)
# and reach the internet through a `next-table` leak to the WAN VRF. The reverse
# path must steer each reply back to the correct VPC by its PAT session — if that
# steering is wrong, one VPC's replies land in the other and its TCP fails.
#
#   vpcA host 172.31.0.10 (vrf vpc-a) ┐  next-table wan          masq -> 203.0.113.2 (shared)
#   vpcB host 172.31.0.10 (vrf vpc-b) ┤ teraplane  e19w 203.0.113.2/24 (vrf wan) ── wan 203.0.113.9
#        (overlapping address!)       ┘
source "$(dirname "$0")/../lib/common.sh"
T=e19
SOCK="$RUNDIR/$T.sock"

section "Topology (two overlapping VPCs + a shared WAN)"
nsadd $T-va; nsadd $T-vb; nsadd $T-wan
vlink ${T}a $T-va eth0; vlink ${T}b $T-vb eth0; vlink ${T}w $T-wan eth0
innns $T-va ip addr add 172.31.0.10/24 dev eth0; innns $T-va ip route add default via 172.31.0.1
innns $T-vb ip addr add 172.31.0.10/24 dev eth0; innns $T-vb ip route add default via 172.31.0.1
innns $T-wan ip addr add 203.0.113.9/24 dev eth0; innns $T-wan ip route add default via 203.0.113.2

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; table vpc-a; address 172.31.0.1/24; nat inside; }
    ${T}b { driver afpacket; table vpc-b; address 172.31.0.1/24; nat inside; }
    ${T}w { driver afpacket; table wan;   address 203.0.113.2/24; nat outside; }
}
routing {
    table vpc-a { route 0.0.0.0/0 { next-table wan; } }
    table vpc-b { route 0.0.0.0/0 { next-table wan; } }
    table wan   { }
}
nat {
    masquerade va { in-table vpc-a; from 172.31.0.0/24; to 203.0.113.2; }
    masquerade vb { in-table vpc-b; from 172.31.0.0/24; to 203.0.113.2; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-wan 203.0.113.9 80 "internet"

section "Both overlapping-address VPCs reach the internet (shared external)"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "tcp port 80 or icmp" "$CAP"
expect_http "vpcA (172.31.0.10 @ vpc-a) -> internet, reply steered back" $T-va "http://203.0.113.9/"
expect_http "vpcB (172.31.0.10 @ vpc-b) -> internet, reply steered back" $T-vb "http://203.0.113.9/"
stop_capture
pcap_has  "the WAN sees the shared external 203.0.113.2 as source" "$CAP" "203\.0\.113\.2\.[0-9]+ > 203\.0\.113\.9\.80"
pcap_lacks "no private 172.31.x source leaks to the WAN"           "$CAP" "172\.31\.0\.10 >"

section "Reverse steering demultiplexes the two VPCs correctly"
# both curls returned "internet" above -> each VPC's reply reached the right host.
# The session table must hold one flow per VPC, both from the same inside IP.
expect_show "show nat sessions has a flow for the shared inside 172.31.0.10" "$SOCK" "172.31.0.10" -- show nat sessions
NSESS=$(rc "$SOCK" show nat sessions 2>/dev/null | grep -c "172.31.0.10")
[ "${NSESS:-0}" -ge 2 ] && pass "two distinct VPC sessions from the overlapping inside IP ($NSESS)" || fail "expected >=2 scoped sessions, got $NSESS"

section "VPC isolation: the WAN cannot reach a private VPC directly"
expect_ping   "vpcA host reaches ITS OWN gateway 172.31.0.1"          $T-va 172.31.0.1
expect_noping "the WAN host cannot reach the private 172.31.0.10 directly (no route back except NAT)" $T-wan 172.31.0.10
expect_noshow "the WAN VRF has no route to the private VPC subnet"    "$SOCK" "172.31.0.0|via 172.31" -- show route 172.31.0.10 -table wan

section "show tables / nat"
expect_show "show tables lists vpc-a"  "$SOCK" "vpc-a" -- show tables
expect_show "show tables lists vpc-b"  "$SOCK" "vpc-b" -- show tables
expect_show "show nat lists both masquerade rules" "$SOCK" "va|vb|vpc-a|vpc-b" -- show nat
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
