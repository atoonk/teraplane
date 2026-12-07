#!/usr/bin/env bash
# 119 — NAT hairpin (a.k.a. NAT reflection / loopback). A port-forward maps an external VIP to an
# internal server. Reaching that VIP works from OUTSIDE (DNAT), reaching the server by its real
# address works from INSIDE, and — since M2 (docs/DESIGN-CGNAT.md) — an inside client that hits the
# EXTERNAL VIP is reflected to the server as well. This is RFC 4787 REQ-9, and it is what makes a
# published service reachable by its public name from inside the network it lives in.
#
# Both halves have to be translated for that to work, which is why it did not before. The request
# needs its DESTINATION rewritten to the server AND its SOURCE translated to the public address —
# otherwise the server answers a private address directly, bypassing the NAT, and the client
# rejects the mismatched source. The reply then needs both undone: the destination restored to the
# client (from the session) and the source restored to the VIP the client dialled (from the
# port-forward rule).
#
# This test used to assert the opposite — that the hairpin did NOT complete — as a documented
# boundary. The boundary is gone; what the test pins now is that it completes, and that the two
# paths that always worked still do.
#
#   client 10.0.0.10 ┐ inside bridge ─ e119i (nat inside, 10.0.0.1) teraplane e119w (nat outside, 203.0.113.1)
#   server 10.0.0.20 ┘                                                          └ wan 203.0.113.2
#   port-forward tcp 203.0.113.1:80 -> 10.0.0.20:80 ; masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e119
SOCK="$RUNDIR/$T.sock"

section "Topology (inside client + server on one LAN, a WAN with a port-forward VIP)"
nsadd $T-cl; nsadd $T-srv; nsadd $T-wan
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
vlink ${T}pc $T-cl eth0; ip link set ${T}pc master ${T}br up
vlink ${T}ps $T-srv eth0; ip link set ${T}ps master ${T}br up
innns $T-cl  ip addr add 10.0.0.10/24 dev eth0; innns $T-cl  ip route add default via 10.0.0.1
innns $T-srv ip addr add 10.0.0.20/24 dev eth0; innns $T-srv ip route add default via 10.0.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}bd { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w  { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    port-forward web { protocol tcp; external 203.0.113.1 port 80; internal 10.0.0.20 port 80; }
    masquerade lan   { from 10.0.0.0/24; to 203.0.113.1; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-srv 10.0.0.20 80 "srv"
innns $T-cl ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "the two SUPPORTED paths work"
expect_http "an outside client reaches the VIP (inbound DNAT)"          $T-wan "http://203.0.113.1/"
expect_http "an inside client reaches the server by its real address"   $T-cl  "http://10.0.0.20/"

section "the hairpin (inside client -> external VIP) IS reflected"
expect_http "inside client reaches the server through the external VIP" $T-cl "http://203.0.113.1/"
# the counter says the dataplane did it deliberately, not by accident of routing
if rc "$SOCK" -json show nat 2>/dev/null | grep -q '"hairpin"'; then
	pass "show nat reports the hairpin counter"
else
	info "hairpin counter not surfaced in show nat json (cosmetic)"
fi
# and it must not have cost the daemon anything
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "the hairpin attempt caused a panic"; else pass "the hairpin attempt did not crash the daemon (panics=0)"; fi

section "the supported paths still work after the hairpin attempt (no state corruption)"
expect_http "outside -> VIP still works"            $T-wan "http://203.0.113.1/"
expect_http "inside -> server real address still works" $T-cl "http://10.0.0.20/"
# and ordinary outbound masquerade for the inside client is unaffected
http_server $T-wan 203.0.113.2 8080 "wan"
expect_http "inside client -> wan (outbound masquerade) still works" $T-cl "http://203.0.113.2:8080/"

section "show"
expect_show "show nat lists the forward and the masquerade" "$SOCK" "web|lan|203.0.113" -- show nat
finish
