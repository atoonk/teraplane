#!/usr/bin/env bash
# 125 — the round-5 finale: one daemon, one config, most of the feature surface at once. An office
# edge where two hosts sit on a bridged, dual-stack LAN behind an IRB gateway; that BVI carries a
# nat-inside role AND an ingress ACL; IPv4 is masqueraded to a WAN uplink while IPv6 routes
# end-to-end; a static route reaches a remote network through a next-hop resolved by dynamic ARP.
# It composes L2 bridging + IRB/BVI + dual-stack + NAT-on-a-BVI + ACL-on-a-BVI + static routing +
# ARP resolution, and proves they cooperate on one packet path rather than only in isolation.
#
#   h1 10.0.0.10/2001:db8::10 ┐ bridge (BVI irb.10 = 10.0.0.1/2001:db8::1, nat inside, acl office-in)
#   h2 10.0.0.11/2001:db8::11 ┘   teraplane e125w (203.0.113.1/30 + 2001:db8:ff::1, nat outside)
#     wan 203.0.113.2 / 2001:db8:ff::2, also owns remote 198.51.100.0/24
#   v4 masq 10.0.0.0/24 -> 203.0.113.1 ; static 198.51.100.0/24 -> 203.0.113.2 ; office-in denies tcp/25
source "$(dirname "$0")/../lib/common.sh"
T=e125
SOCK="$RUNDIR/$T.sock"

section "Topology (bridged dual-stack office LAN + a WAN uplink to a remote net)"
nsadd $T-h1; nsadd $T-h2; nsadd $T-wan
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
i=0; for ns in $T-h1 $T-h2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.0.1$i/24 dev eth0;          innns $ns ip route add default via 10.0.0.1
	innns $ns ip -6 addr add 2001:db8::1$i/64 dev eth0 nodad; innns $ns ip -6 route add default via 2001:db8::1
	i=$((i+1))
done
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0;   innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip -6 addr add 2001:db8:ff::2/64 dev eth0 nodad; innns $T-wan ip -6 route add default via 2001:db8:ff::1
innns $T-wan ip addr add 198.51.100.10/24 dev eth0   # the remote network lives behind the WAN host

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}bd { driver afpacket; bridge-domain office; }
    irb    { unit 10 { address 10.0.0.1/24; address 2001:db8::1/64; nat inside; ingress-acl office-in; } }
    ${T}w  { driver afpacket; address 203.0.113.1/30; address 2001:db8:ff::1/64; nat outside; }
}
bridge-domains { office { l3-interface irb.10; mac 02:00:00:00:aa:01; } }
acl {
    filter office-in {
        term no-smtp { protocol tcp; destination-port 25; count blk-smtp; action deny; }
        default-action permit;
    }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing { table main { route 198.51.100.0/24 { next-hop 203.0.113.2; } } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-wan 203.0.113.2 80 "wan-web"
http_server $T-wan 203.0.113.2 25 "wan-smtp"   # a real listener on 25 so the ACL (not a closed port) blocks it
innns $T-h1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h1 ping6 -c1 -W1 2001:db8::1 >/dev/null 2>&1

section "1) L2 bridging + the dual-stack IRB gateway"
expect_ping   "h1 -> h2 bridged (v4)"          $T-h1 10.0.0.11
expect_ping6  "h1 -> h2 bridged (v6)"          $T-h1 2001:db8::11
expect_ping   "h1 -> BVI gateway (v4)"         $T-h1 10.0.0.1
expect_ping6  "h1 -> BVI gateway (v6)"         $T-h1 2001:db8::1

section "2) dual-stack egress: v4 masqueraded, v6 end-to-end, from behind the BVI"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp or icmp6" "$CAP"
innns $T-h1 ping  -c2 -i0.3 -W2 203.0.113.2    >/dev/null 2>&1
innns $T-h1 ping6 -c2 -i0.3 -W2 2001:db8:ff::2 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has  "v4 egresses masqueraded as 203.0.113.1"          "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"
pcap_has  "v6 egresses with the real host source (no NAT)"  "$CAP" "2001:db8::10 > 2001:db8:ff::2"
pcap_lacks "the private v4 source never leaked to the WAN"  "$CAP" "10\.0\.0\.10 >"
expect_ping  "h1 -> WAN (v4)" $T-h1 203.0.113.2
expect_ping6 "h1 -> WAN (v6)" $T-h1 2001:db8:ff::2

section "3) a static route to a remote net, reached over the ARP-resolved next-hop + masqueraded"
CAP2="$RUNDIR/rem.pcap"; capture $T-wan eth0 "icmp" "$CAP2"
innns $T-h1 ping -c2 -i0.3 -W2 198.51.100.10 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has "the remote net is reached via the static route, masqueraded as 203.0.113.1" "$CAP2" "203\.0\.113\.1 > 198\.51\.100\.10"
expect_ping "h1 -> remote 198.51.100.10 (static route via 203.0.113.2)" $T-h1 198.51.100.10

section "4) the BVI ingress ACL filters the office hosts' outbound traffic"
expect_http "h1 -> WAN web (tcp/80) is permitted" $T-h1 "http://203.0.113.2/"
if innns $T-h1 nc -w3 -z 203.0.113.2 25 >/dev/null 2>&1; then fail "h1 -> WAN smtp(25) should be blocked by office-in"; else pass "h1 -> WAN smtp(25) blocked by the BVI ingress ACL"; fi
[ "$(acl_hits "$SOCK" no-smtp)" -gt 0 ] && pass "the office-in no-smtp term counted the blocked SYN" || fail "no-smtp term recorded no hits"

section "5) everything is consistent in the control plane"
expect_show "show bridge-domains has the dual-stack NAT+ACL BVI" "$SOCK" "irb.10|office" -- show bridge-domains
expect_show "show nat has the masquerade"                        "$SOCK" "lan|203.0.113.1" -- show nat
expect_show "show acl has the office filter"                     "$SOCK" "office-in" -- show acl
expect_show "show route 198.51.100.10 resolves via 203.0.113.2"  "$SOCK" "203.0.113.2" -- show route 198.51.100.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero across the whole composition"; fi
finish
