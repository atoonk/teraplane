#!/usr/bin/env bash
# 474 — CGNAT with stateful filters on EGRESS as well as ingress.
#
# A conversation through the NAT has two tuples. The flow table keeps it under
# the inside one, which is what the subscriber interface sees when it creates
# the flow. An egress filter on the `nat outside` interface runs after nat44
# and sees the outside tuple. It has to look the packet up under the inside one.
# Looked up as it stands, it is found nowhere: a second flow record for the same
# conversation, `show flows` with both 100.64.0.10 and the pool address for one
# ping, and an egress term on `state established` that never matches outbound
# traffic of a live conversation, because each packet of it is a new one there.
#
#   sub 100.64.0.10 ─ e474a (nat inside, table main)  teraplane e474b (nat outside) ─ svc 203.0.113.10
#   vpc 100.64.1.10 ─ e474c (nat inside, table vpc)         pool 198.51.100.0/29
#
# The second subscriber sits in a routing table of its own. Its conversation
# is keyed in that table, and the filters on the public interface and on its
# own interface's egress have to find it there.
source "$(dirname "$0")/../lib/common.sh"
T=e474
SOCK="$RUNDIR/$T.sock"

section "Topology (subscriber behind CGNAT, service on the public side)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
vlink ${T}c $T-c eth0
innns $T-c ip addr add 100.64.1.10/24 dev eth0
innns $T-c ip route add default via 100.64.1.1
innns $T-a ip addr add 100.64.0.10/24 dev eth0
innns $T-a ip route add default via 100.64.0.1
innns $T-b ip addr add 203.0.113.10/24 dev eth0
innns $T-b ip route add 198.51.100.0/29 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 100.64.0.1/24;  nat inside;  ingress-acl subscriber-out; egress-acl subscriber-in; }
    ${T}b { driver afpacket; address 203.0.113.1/24; nat outside; ingress-acl public-in;      egress-acl public-out; }
    ${T}c { driver afpacket; table vpc; address 100.64.1.1/24; nat inside; ingress-acl subscriber-out; egress-acl vpc-in; }
}
acl {
    filter subscriber-out {
        term opens       { state new; action permit; }
        term established { state established; action permit; }
        default-action deny;
    }
    filter public-in {
        term public-returns { state established; action permit; }
        default-action deny;
    }
    # Egress on the public interface, after nat44. The first packet of a
    # conversation is a new one here too: the ingress filter made the record,
    # and it takes a packet that has passed this filter to make the
    # conversation established. Every later one is established, which it can
    # only be if this filter finds the record the ingress made.
    filter public-out {
        term out-established { state established; count out-est; action permit; }
        term out-new         { state new; count out-new; action permit; }
        default-action deny;
    }
    # Egress on the subscriber interface, after the return was translated back.
    filter subscriber-in {
        term in-established { state established; count in-est; action permit; }
        default-action deny;
    }
    filter vpc-in {
        term vpc-established { state established; count vpc-est; action permit; }
        default-action deny;
    }
}
nat {
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 100.64.0.0/24; pool public; }
    cgnat vpc  { in-table vpc; from 100.64.1.0/24; pool public; }
    timeouts { udp 300; icmp 60; }
}
routing {
    table main { }
    table vpc  { route 0.0.0.0/0 { next-table main; } }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# flows_json: the flow list as "proto src:sport dst:dport" lines
flows() { rc "$SOCK" show flows 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
active() { rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('active',''))
except Exception: print('')" 2>/dev/null; }

section "traffic passes all four filters"
expect_ping "subscriber pings the service" $T-a 203.0.113.10
http_server $T-b 203.0.113.10 9474
expect_http "subscriber reaches the service over TCP" $T-a "http://203.0.113.10:9474/"
e0=$(acl_hits "$SOCK" out-established); n0=$(acl_hits "$SOCK" out-new)
innns $T-b bash -c "timeout 6 nc -u -l -p 9000 >/dev/null 2>&1 &"
sleep 0.3
innns $T-a bash -c "for i in 1 2 3; do echo probe; sleep 0.2; done | timeout 3 nc -u -w1 -p 5474 203.0.113.10 9000" >/dev/null 2>&1
e1=$(acl_hits "$SOCK" out-established); n1=$(acl_hits "$SOCK" out-new)
expect_show "the translation really happened" "$SOCK" "198\.51\.100\.[0-7]" -- show nat sessions

section "one conversation is one flow, under the subscriber's tuple"
echo "  flows:"; flows | sed 's/^/    /'
expect_show "the UDP conversation is tracked under the subscriber's address" "$SOCK" "udp .*100\.64\.0\.10:5474.*203\.0\.113\.10:9000" -- show flows
expect_noshow "no flow is keyed on a pool address" "$SOCK" "198\.51\.100\.[0-7]" -- show flows
n=$(flows | grep -cE "udp .*203\.0\.113\.10:9000")
[ "$n" = 1 ] && pass "the UDP conversation is one flow record" || fail "the UDP conversation has $n flow records, want 1"
n=$(flows | grep -cE "^ *icmp|[[:space:]]icmp[[:space:]]")
[ "$n" = 1 ] && pass "the ping is one flow record" || fail "the ping has $n flow records, want 1"

section "each packet is counted once"
# Three datagrams out and nothing back. Each passes subscriber-in on the way in
# and public-out on the way out, and the flow record has to say three.
pkts() { rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    print(' '.join(str(f.get('packets')) for f in (d.get('flows') or []) if f.get('dest')==sys.argv[1]))
except Exception: print('')" "$1" 2>/dev/null; }
n=$(pkts 203.0.113.10:9000)
[ "$n" = 3 ] && pass "three datagrams are three packets in the flow record" || fail "the flow of three datagrams counts '$n' packets, want 3"

section "the egress filters see the conversation the ingress filter created"
# The three datagrams alone, from a socket that had sent nothing before: the
# first opens the conversation at this filter, the others find it.
[ $((n1 - n0)) = 1 ] && pass "public-out saw the first of three datagrams as new" || fail "public-out read $((n1 - n0)) of three datagrams as new, want 1"
[ $((e1 - e0)) = 2 ] && pass "public-out saw the other two as established" || fail "public-out read $((e1 - e0)) of three datagrams as established, want 2: looked up under the post-NAT tuple"
i=$(acl_hits "$SOCK" in-established)
[ "${i:-0}" -gt 0 ] && pass "subscriber-in matched the returns as established ($i)" || fail "subscriber-in matched nothing"

section "a subscriber in a routing table of its own"
before=$(active)
e0=$(acl_hits "$SOCK" out-established); n0=$(acl_hits "$SOCK" out-new)
innns $T-b bash -c "timeout 6 nc -u -l -p 9001 >/dev/null 2>&1 &"
sleep 0.3
innns $T-c bash -c "for i in 1 2 3; do echo probe; sleep 0.2; done | timeout 3 nc -u -w1 -p 5475 203.0.113.10 9001" >/dev/null 2>&1
e1=$(acl_hits "$SOCK" out-established); n1=$(acl_hits "$SOCK" out-new)
expect_ping "the VPC subscriber pings the service" $T-c 203.0.113.10
expect_http "the VPC subscriber reaches the service over TCP" $T-c "http://203.0.113.10:9474/"
echo "  flows:"; flows | grep -E "100\.64\.1\.10|:9001|PROTO" | sed 's/^/    /'
n=$(flows | grep -cE "udp .*203\.0\.113\.10:9001")
[ "$n" = 1 ] && pass "the VPC subscriber's UDP conversation is one flow record" || fail "the VPC subscriber's UDP conversation has $n flow records, want 1"
expect_noshow "still no flow keyed on a pool address" "$SOCK" "198\.51\.100\.[0-7]" -- show flows
n=$(pkts 203.0.113.10:9001)
[ "$n" = 3 ] && pass "the VPC subscriber's three datagrams are three packets" || fail "the VPC subscriber's flow of three datagrams counts '$n' packets, want 3"
v=$(acl_hits "$SOCK" vpc-established)
[ "${v:-0}" -gt 0 ] && pass "vpc-in matched the returns as established ($v)" || fail "vpc-in matched nothing"
[ $((n1 - n0)) = 1 ] && [ $((e1 - e0)) = 2 ] && pass "public-out saw its three datagrams as one new and two established" \
	|| fail "public-out read the VPC subscriber's three datagrams as $((n1 - n0)) new and $((e1 - e0)) established, want 1 and 2"

section "the filters are still filters"
expect_noping "unsolicited inbound ping to the pool address is denied" $T-b 198.51.100.1
expect_tcp_refused "unsolicited inbound TCP to the pool address is denied" $T-b 198.51.100.1 9474

section "No panics"
grep -q "panic" "$RUNDIR/$T.sock.log" && fail "panic in the daemon log" || pass "no panics"
finish
