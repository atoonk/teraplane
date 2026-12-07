#!/usr/bin/env bash
# 16 — inter-VLAN routing between two bridge domains via their BVIs. Two VLANs,
# two IRB bridge domains, each with its own BVI gateway; a host in VLAN 10 reaches
# a host in VLAN 20 by routing BVI->BVI (bridge -> irb.10 -> route -> irb.20 ->
# bridge), dual-stack. An ingress ACL on one BVI filters the inter-VLAN traffic.
#
#   hostA(vlan10) 10.10.0.10 ─ p10 ┐ bd10/irb.10 10.10.0.1  ── route ──  bd20/irb.20 10.20.0.1 ┌ p20 ─ hostB(vlan20) 10.20.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e16
SOCK="$RUNDIR/$T.sock"

vhost() { # <ns> <vid> <v4/plen> <v6/plen> <gw4> <gw6>
	local ns="$1" vid="$2"
	innns "$ns" ip link add link eth0 name eth0.$vid type vlan id $vid
	innns "$ns" ip link set eth0.$vid up
	innns "$ns" ip addr add "$3" dev eth0.$vid
	innns "$ns" ip -6 addr add "$4" dev eth0.$vid nodad
	innns "$ns" ip route add default via "$5"
	innns "$ns" ip -6 route add default via "$6"
}

section "Topology (two VLANs, two bridge domains + BVIs)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}p10 $T-ha eth0
vlink ${T}p20 $T-hb eth0
vhost $T-ha 10 10.10.0.10/24 2001:db8:10::10/64 10.10.0.1 2001:db8:10::1
vhost $T-hb 20 10.20.0.10/24 2001:db8:20::10/64 10.20.0.1 2001:db8:20::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}p10 { driver afpacket; vlan 10 { bridge-domain bd10; } }
    ${T}p20 { driver afpacket; vlan 20 { bridge-domain bd20; } }
    irb {
        unit 10 { address 10.10.0.1/24; address 2001:db8:10::1/64; ingress-acl guard; }
        unit 20 { address 10.20.0.1/24; address 2001:db8:20::1/64; }
    }
}
bridge-domains {
    bd10 { l3-interface irb.10; mac 02:00:00:00:10:01; }
    bd20 { l3-interface irb.20; mac 02:00:00:00:20:01; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Each host reaches its own BVI gateway"
expect_ping  "hostA -> irb.10 gateway (v4)" $T-ha 10.10.0.1
expect_ping6 "hostB -> irb.20 gateway (v6)" $T-hb 2001:db8:20::1

section "Inter-VLAN routing between BVIs (bridge -> route -> bridge)"
expect_ping  "hostA(vlan10) -> hostB(vlan20) (v4, routed BVI->BVI)" $T-ha 10.20.0.10
expect_ping6 "hostA(vlan10) -> hostB(vlan20) (v6, routed BVI->BVI)" $T-ha 2001:db8:20::10
expect_ping  "hostB(vlan20) -> hostA(vlan10) (v4 return)"           $T-hb 10.10.0.10

section "Ingress ACL on the BVI filters inter-VLAN traffic"
http_server $T-hb 10.20.0.10 80 "vlan20-ok"
expect_http        "hostA -> hostB:80 allowed across VLANs" $T-ha "http://10.20.0.10/"
expect_tcp_refused "hostA -> hostB:23 blocked by irb.10 ingress ACL" $T-ha 10.20.0.10 23
expect_acl_hit     "the blocked inter-VLAN SYN hit no-telnet" "$SOCK" no-telnet 0

section "show bridge-domains + neighbors reflect both domains"
expect_show "show bridge-domains lists bd10" "$SOCK" "bd10" -- show bridge-domains
expect_show "show bridge-domains lists bd20" "$SOCK" "bd20" -- show bridge-domains
expect_show "BVI irb.10 has hostA neighbor" "$SOCK" "10.10.0.10" -- show neighbors
expect_show "BVI irb.20 has hostB neighbor" "$SOCK" "10.20.0.10" -- show neighbors
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
