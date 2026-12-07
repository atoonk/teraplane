#!/usr/bin/env bash
# 121 — a realistic three-zone branch edge on one daemon: a private LAN masqueraded to the
# internet, a DMZ server published to the internet by a port-forward, and a WAN ingress ACL that
# blocks a management port from the outside even though a forward exists for it. This composes
# NAT masquerade + port-forward DNAT + a stateless WAN ACL + inter-zone routing all at once, and
# checks the security posture holds: outsiders reach only what is published, insiders reach the
# internet masqueraded, the two inside zones route to each other, and the ACL wins over the
# shadowed forward (acl-input runs before DNAT).
#
#   LAN  hostL 10.0.0.10 ─ e121l (nat inside)   ┐
#   DMZ  dmz   172.16.0.10 ─ e121d (nat inside)  ┼ teraplane e121w (nat outside, wan-in acl) ─ wan 203.0.113.2
#   pf: tcp 203.0.113.1:80 -> dmz:80  AND  :23 -> dmz:23 (shadowed by the ACL)
#   masq: 10.0.0.0/24 -> 203.0.113.1   wan-in: deny tcp/23
source "$(dirname "$0")/../lib/common.sh"
T=e121
SOCK="$RUNDIR/$T.sock"

section "Topology (LAN + DMZ + WAN zones)"
nsadd $T-lan; nsadd $T-dmz; nsadd $T-wan
vlink ${T}l $T-lan eth0; vlink ${T}d $T-dmz eth0; vlink ${T}w $T-wan eth0
innns $T-lan ip addr add 10.0.0.10/24 dev eth0;   innns $T-lan ip route add default via 10.0.0.1
innns $T-dmz ip addr add 172.16.0.10/24 dev eth0; innns $T-dmz ip route add default via 172.16.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24;    nat inside; }
    ${T}d { driver afpacket; address 172.16.0.1/24;  nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; ingress-acl wan-in; }
}
acl {
    filter wan-in {
        term block-telnet { protocol tcp; destination-port 23; count blk-telnet; action deny; }
        default-action permit;
    }
}
nat {
    port-forward web    { protocol tcp; external 203.0.113.1 port 80; internal 172.16.0.10 port 80; }
    port-forward telnet { protocol tcp; external 203.0.113.1 port 23; internal 172.16.0.10 port 23; }
    masquerade lan      { from 10.0.0.0/24; to 203.0.113.1; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-dmz 172.16.0.10 80 "dmz-web"
http_server $T-dmz 172.16.0.10 23 "dmz-telnet"   # a listener on 23 to prove the ACL, not the port, blocks it
http_server $T-dmz 172.16.0.10 8081 "dmz-internal"   # a DMZ service with no forward
http_server $T-wan 203.0.113.2 8080 "wan-svc"
innns $T-lan ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "insiders reach the internet, masqueraded"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "tcp port 8080 or icmp" "$CAP"
expect_http "LAN host -> internet (masqueraded outbound)" $T-lan "http://203.0.113.2:8080/"
sleep 0.3; stop_capture
pcap_has  "the internet sees the LAN host as 203.0.113.1 (masqueraded)" "$CAP" "203\.0\.113\.1\.[0-9]+ > 203\.0\.113\.2\.8080"
pcap_lacks "the private LAN address never left the edge"               "$CAP" "10\.0\.0\.10"

section "outsiders reach only what is published"
expect_http "WAN client -> the published DMZ web VIP (203.0.113.1:80)" $T-wan "http://203.0.113.1/"
# a forward for :23 EXISTS, but the WAN ACL denies it before DNAT -> still blocked
if innns $T-wan nc -w3 -z 203.0.113.1 23 >/dev/null 2>&1; then fail "WAN -> VIP:23 should be blocked by wan-in despite the forward"; else pass "WAN -> VIP:23 blocked by the ACL even though a forward exists (acl before DNAT)"; fi
[ "$(acl_hits "$SOCK" block-telnet)" -gt 0 ] && pass "the wan-in block-telnet term counted the dropped SYN" || fail "block-telnet recorded no hits"
expect_noping "WAN client cannot reach the private LAN host directly" $T-wan 10.0.0.10

section "a broad masquerade also NATs inter-inside traffic, and the replies come back"
# teraplane runs NAT pre-routing at the ingress inside interface and only exempts the router's own
# addresses (docs/DESIGN-NAT.md: "we forgo egress-dependent masquerade"). So a LAN-sourced packet
# to the DMZ (another inside zone) is ALSO masqueraded to the WAN address: the DMZ sees
# 203.0.113.1, never the LAN host. Its reply to that address arrives on an inside interface and
# is matched to the session there, so the exchange round-trips, for a TCP port that is not
# published and for ICMP echo alike. (Until 4dcbd34 the echo reply alone was lost: an echo's
# session is keyed by its Identifier, and the inside role looked it up as a source port. This
# lab then asserted that loss as the boundary; TCP never had it.)
CAP2="$RUNDIR/dmz.pcap"; capture $T-dmz eth0 "icmp" "$CAP2"
innns $T-lan ping -c2 -i0.3 -W1 172.16.0.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the DMZ sees the LAN host as 203.0.113.1 (masqueraded pre-routing, by design)" "$CAP2" "203\.0\.113\.1 > 172\.16\.0\.10"
pcap_lacks "the LAN address is never seen in the DMZ" "$CAP2" "10\.0\.0\.10"
expect_ping "LAN -> DMZ ping round-trips through the masquerade" $T-lan 172.16.0.10
expect_http "LAN -> DMZ on a port that is not published round-trips too" $T-lan "http://172.16.0.10:8081/"
# A published service is reached from inside both ways: at its VIP (the hairpin), where the
# answer comes back from the VIP, and at its own address, where it comes back from that address.
# The session remembers which one the client dialled. (This lab used to state the opposite as a
# rule, "the forward's reverse translation rewrites every reply from 172.16.0.10:80 to
# 203.0.113.1:80, whoever asked", which made the server unreachable at its own address.)
expect_http "LAN -> the published DMZ web VIP (hairpin)" $T-lan "http://203.0.113.1/"
expect_http "LAN -> the published DMZ web server at its own address" $T-lan "http://172.16.0.10/"
expect_http "and the VIP again, after the direct connection" $T-lan "http://203.0.113.1/"

section "show"
expect_show "show nat lists both forwards and the masquerade" "$SOCK" "web|telnet|lan" -- show nat
expect_show "show acl lists the WAN filter"                   "$SOCK" "wan-in" -- show acl
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
