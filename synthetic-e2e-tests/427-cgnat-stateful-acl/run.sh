#!/usr/bin/env bash
# 427 — CGNAT with a stateful policy on BOTH sides, the shape a real carrier
# edge has: `state new` opens outbound on the subscriber interface, `state
# established` lets the answer back in on the public interface, and nothing
# else gets in. Found in a three-host lab: attaching an ordinary
# established-only filter to the NAT outside interface black-holed every
# subscriber's return traffic, because the flow the inside created is keyed on
# the pre-NAT tuple while the outside filter looks the packet up post-NAT.
#
# No other scenario combines `nat outside` with `state established`: the NAT
# labs are stateless and the stateful-firewall labs (401/403/404) have no NAT,
# which is exactly why this shipped.
#
#   sub 100.64.0.10 ─ e427a (nat inside, subscriber-out) teraplane e427b (nat outside, public-in) ─ svc 203.0.113.10
#                                        pool 198.51.100.0/29
source "$(dirname "$0")/../lib/common.sh"
T=e427
SOCK="$RUNDIR/$T.sock"

section "Topology (subscriber behind CGNAT, service on the public side)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 100.64.0.10/24 dev eth0
innns $T-a ip route add default via 100.64.0.1
innns $T-b ip addr add 203.0.113.10/24 dev eth0
# the pool is routed back to the router, as it would be by the upstream
innns $T-b ip route add 198.51.100.0/29 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 100.64.0.1/24;  nat inside;  ingress-acl subscriber-out; }
    ${T}b { driver afpacket; address 203.0.113.1/24; nat outside; ingress-acl public-in; }
}
acl {
    filter subscriber-out {
        term deny-test-port { protocol tcp; destination-port 4444; count denied-4444; action deny; }
        term allow-tcp      { protocol tcp; destination-port 9427; state new; count opened; action permit; }
        term allow-udp      { protocol udp; destination-port 9000; state new; action permit; }
        term allow-icmp     { protocol icmp; state new; action permit; }
        term established    { state established; action permit; }
        default-action deny;
    }
    filter public-in {
        term bgp-request { protocol tcp; destination-port 179; action permit; }
        term bgp-reply   { protocol tcp; source-port 179; action permit; }
        # Named differently from subscriber-out's established term on purpose:
        # acl_hits matches by TERM name across every filter and keeps the last
        # hit, so two terms sharing a name make the assertion below read
        # whichever filter happened to print last.
        term public-returns { state established; action permit; }
        # An ICMP error belongs to the flow it QUOTES, but the flow table does
        # not track non-echo ICMP, so an unreachable or a time-exceeded reads
        # as new and an established-only filter eats it. That silently breaks
        # path MTU discovery for every subscriber, so a public filter needs
        # terms of its own for the error types.
        term icmp-unreachable { protocol icmp; icmp-type 3; action permit; }
        term icmp-time-exceeded { protocol icmp; icmp-type 11; action permit; }
        default-action deny;
    }
}
nat {
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 100.64.0.0/10; pool public; }
    timeouts { udp 300; icmp 60; }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "a subscriber's own traffic survives a two-sided stateful policy"
# ICMP first: it has no handshake, so a broken return path is unambiguous.
expect_ping "subscriber pings the service through CGNAT" $T-a 203.0.113.10

http_server $T-b 203.0.113.10 9427
expect_http "subscriber reaches the service over TCP" $T-a "http://203.0.113.10:9427/"
expect_tcp_open "subscriber opens TCP 9427 (state new)" $T-a 203.0.113.10 9427

section "the translation really happened"
expect_show "a session exists in the pool" "$SOCK" "198\.51\.100\.[0-7]" -- show nat sessions
expect_show "the subscriber is behind the pool" "$SOCK" "100\.64\.0\.10" -- show nat sessions

section "the outside filter is still a filter"
# Unsolicited inbound to the pool address belongs to no flow: still denied.
expect_tcp_refused "unsolicited inbound to the pool address is denied" $T-b 198.51.100.1 9427
expect_noping "unsolicited inbound ping to the pool address is denied" $T-b 198.51.100.1
# And the inside policy still denies what it names.
expect_tcp_refused "subscriber is denied TCP 4444 by its own policy" $T-a 203.0.113.10 4444
d=$(acl_hits "$SOCK" deny-test-port)
[ "${d:-0}" -gt 0 ] && pass "the deny term counted the blocked connection ($d)" || fail "deny-test-port never counted"

section "the established term on the public side is what let the answers in"
r=$(acl_hits "$SOCK" public-returns)
[ "${r:-0}" -gt 0 ] && pass "public-in established matched return traffic ($r packets)" || fail "public-in established matched nothing: return traffic came in some other way"

section "ICMP errors reach the subscriber (path MTU discovery keeps working)"
# The service's kernel answers a UDP probe to a closed port with a port
# unreachable. It is addressed to the pool address and belongs to no tracked
# flow, so only the icmp-errors term above can let it in.
CAP="$RUNDIR/icmp.pcap"; capture $T-a eth0 "icmp" "$CAP"
# udp/9000 is permitted outbound (allow-wireblast) and nothing listens on it,
# so the service's kernel answers with a port unreachable.
innns $T-a bash -c "echo probe | timeout 2 nc -u -w1 203.0.113.10 9000" >/dev/null 2>&1
sleep 1; stop_capture
CAPS="$RUNDIR/icmp-svc.pcap"
if ! tcpdump -r "$CAP" -nn 2>/dev/null | grep -qi "unreachable"; then
    echo "  DIAG acl:"; rc "$SOCK" show acl 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^/    /'
    echo "  DIAG counters:"; rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -iE "icmp|drop|nat" | sed 's/^/    /'
    echo "  DIAG subscriber pcap:"; tcpdump -r "$CAP" -nn 2>/dev/null | head -5 | sed 's/^/    /'
fi
pcap_has "the subscriber received the port unreachable" "$CAP" "unreachable"

section "No panics"
grep -q "panic" "$RUNDIR/$T.sock.log" && fail "panic in the daemon log" || pass "no panics"

finish
