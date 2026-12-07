#!/usr/bin/env bash
# 20 — ACL actions beyond permit/deny/reject (scenario 04 covered the match surface):
#   - `count` (non-terminal): counts matching traffic AND lets it pass;
#   - egress ACL: a filter on the OUTPUT interface (post-routing);
#   - implicit deny: a filter with no default drops (and counts) unmatched traffic;
#   - an IPv6 ACL term filtering v6 traffic.
#
#   hostA 10.0.1.10 ─ e20a (ingress guard-in) teraplane e20b (egress guard-out) ─ hostB 10.0.2.10
#   hostC 10.0.3.10 ─ e20c (ingress guard-strict: permit :80 only, implicit-deny)
source "$(dirname "$0")/../lib/common.sh"
T=e20
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-ha; nsadd $T-hb; nsadd $T-hc
vlink ${T}a $T-ha eth0; vlink ${T}b $T-hb eth0; vlink ${T}c $T-hc eth0
innns $T-ha ip addr add 10.0.1.10/24 dev eth0
innns $T-ha ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad
innns $T-ha ip route add default via 10.0.1.1
innns $T-ha ip -6 route add default via 2001:db8:1::1
innns $T-hb ip addr add 10.0.2.10/24 dev eth0
innns $T-hb ip -6 addr add 2001:db8:2::10/64 dev eth0 nodad
innns $T-hb ip route add default via 10.0.2.1
innns $T-hb ip -6 route add default via 2001:db8:2::1
innns $T-hc ip addr add 10.0.3.10/24 dev eth0; innns $T-hc ip route add default via 10.0.3.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; ingress-acl guard-in; }
    ${T}b { driver afpacket; address 10.0.2.1/24; address 2001:db8:2::1/64; egress-acl guard-out; }
    ${T}c { driver afpacket; address 10.0.3.1/24; ingress-acl guard-strict; }
}
acl {
    filter guard-in {
        term web       { protocol tcp; destination-port 80; count web-hits; action permit; }
        term v6-telnet { family inet6; protocol tcp; destination-port 23; action deny; }
        default-action permit;
    }
    filter guard-out {
        term block-9000 { protocol tcp; destination-port 9000; action deny; }
        default-action permit;
    }
    filter guard-strict {
        term only-web { protocol tcp; destination-port 80; action permit; }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-hb 10.0.2.10 80   "web"
http_server $T-hb 10.0.2.10 9000 "svc9000"
_ping $T-hb "" 10.0.1.10 >/dev/null 2>&1; _ping $T-hb "" 10.0.3.10 >/dev/null 2>&1  # warm neighbors

section "count action: counts matching traffic AND permits it"
b=$(acl_hits "$SOCK" web)
expect_http "hostA -> hostB:80 permitted (count term is non-terminal)" $T-ha "http://10.0.2.10/"
expect_acl_hit "the counted web term incremented (traffic still passed)" "$SOCK" web "$b"

section "egress ACL: a filter on the OUTPUT interface blocks post-routing"
b=$(acl_hits "$SOCK" block-9000)
expect_tcp_refused "hostA -> hostB:9000 blocked by the egress ACL on e20b" $T-ha 10.0.2.10 9000
expect_acl_hit "the egress block-9000 term incremented" "$SOCK" block-9000 "$b"
expect_tcp_open  "hostA -> hostB:80 still open (egress default permit)" $T-ha 10.0.2.10 80

section "implicit deny: unmatched traffic is dropped and counted"
expect_tcp_open    "hostC -> hostB:80 permitted by the only term" $T-hc 10.0.2.10 80
expect_tcp_refused "hostC -> hostB:9000 hits the implicit deny"   $T-hc 10.0.2.10 9000
expect_show "show acl reports implicit denies" "$SOCK" "implicit den" -- show acl
if rc "$SOCK" show acl 2>/dev/null | grep -iE "implicit den" | grep -qE "[1-9]"; then pass "implicit-deny counter is nonzero"; else fail "implicit-deny counter did not increment"; fi

section "IPv6 ACL term filters v6 traffic"
expect_ping6 "hostA -> hostB (v6 ICMP permitted, warms ND)" $T-ha 2001:db8:2::10
b=$(acl_hits "$SOCK" v6-telnet)
CAPv="$RUNDIR/hb6.pcap"; capture $T-hb eth0 "ip6 and tcp port 23" "$CAPv"
innns $T-ha python3 -c "from scapy.all import *
send(IPv6(dst='2001:db8:2::10')/TCP(dport=23,flags='S'), count=3, verbose=0)"
sleep 0.4; stop_capture
expect_acl_hit "the inet6 v6-telnet term matched the v6 SYN" "$SOCK" v6-telnet "$b"
pcap_lacks "the blocked v6 SYN never reaches hostB:23" "$CAPv" "> 2001:db8:2::10\.23"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
