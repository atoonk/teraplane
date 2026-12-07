#!/usr/bin/env bash
# 04 — stateless ACL filtering, the sensitive match surface. An ingress filter
# on the hostA-facing interface denies specific traffic; scapy crafts packets
# that each match exactly one term (fragment, packet-length, tcp-flags syn!ack,
# dport, icmp-type, family inet6) and we assert via per-term HITS (the text MATCH
# column does not render those criteria) plus real delivery / non-delivery.
# One term uses `reject` -> the sender gets an ICMP admin-prohibited.
#
#   hostA 10.0.4.10 / 2001:db8:4::10 ─ e04a (ingress-acl guard) teraplane e04b ─ hostB 10.0.5.10 / 2001:db8:5::10
source "$(dirname "$0")/../lib/common.sh"
T=e04
SOCK="$RUNDIR/$T.sock"
DIR="$(cd "$(dirname "$0")" && pwd)"
D4=10.0.5.10; D6=2001:db8:5::10
scapy_send() { innns $T-a python3 "$DIR/send.py" "$1" "$D4" "$D6"; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.4.10/24 dev eth0
innns $T-a ip -6 addr add 2001:db8:4::10/64 dev eth0 nodad
innns $T-a ip route add default via 10.0.4.1
innns $T-a ip -6 route add default via 2001:db8:4::1
innns $T-b ip addr add 10.0.5.10/24 dev eth0
innns $T-b ip -6 addr add 2001:db8:5::10/64 dev eth0 nodad
innns $T-b ip route add default via 10.0.5.1
innns $T-b ip -6 route add default via 2001:db8:5::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.4.1/24; address 2001:db8:4::1/64; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.5.1/24; address 2001:db8:5::1/64; }
}
acl {
    filter guard {
        term drop-frag     { fragment yes; action deny; }
        term drop-jumbo    { packet-length 1400-65535; action deny; }
        term drop-telnet   { protocol tcp; destination-port 23; action deny; }
        term reject-8080   { protocol tcp; destination-port 8080; action reject; }
        term drop-synflood { protocol tcp; destination-port 7777; tcp-flags syn,!ack; action deny; }
        term drop-ping     { protocol icmp; icmp-type 8; action deny; }
        term drop-icmp6    { family inet6; protocol icmpv6; icmp-type 128; action deny; }
        default-action permit;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# Warm teraplane's neighbor table for BOTH hosts so a single crafted packet is not
# lost to the router's first-packet ARP/ND. hostB -> hostA pings enter on the
# unfiltered interface (and the echo REPLY is type 0/129, which the drop-ping /
# drop-icmp6 terms do not match), so this resolves both directions cleanly.
_ping $T-b "" 10.0.4.10 >/dev/null 2>&1; _ping $T-b -6 2001:db8:4::10 >/dev/null 2>&1

section "show acl: the filter + terms are visible (checked while the daemon is idle)"
expect_show "show acl lists the guard filter"    "$SOCK" "guard" -- show acl
expect_show "show acl shows the default action"  "$SOCK" "default|permit" -- show acl

section "fragment yes: fragmented traffic is dropped, unfragmented passes"
b=$(acl_hits "$SOCK" drop-frag); scapy_send frag;   expect_acl_hit "fragmented packet hits drop-frag"  "$SOCK" drop-frag "$b"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "udp port 9999" "$CAP"; scapy_send nofrag; stop_capture
pcap_has "unfragmented UDP reaches hostB (default permit)" "$CAP" "> 10\.0\.5\.10\.9999"
CAP2="$RUNDIR/bf.pcap"; capture $T-b eth0 "" "$CAP2"; scapy_send frag; stop_capture
pcap_lacks "fragmented UDP does NOT reach hostB" "$CAP2" "10\.0\.5\.10\.9999"

section "packet-length 1400-65535: oversize is dropped"
b=$(acl_hits "$SOCK" drop-jumbo); scapy_send jumbo; expect_acl_hit "1478B packet hits drop-jumbo" "$SOCK" drop-jumbo "$b"

section "destination-port: telnet (23) blocked, an unfiltered port passes"
http_server $T-b 10.0.5.10 9000
b=$(acl_hits "$SOCK" drop-telnet)
expect_tcp_refused "hostA -> hostB:23 blocked by drop-telnet" $T-a 10.0.5.10 23
expect_acl_hit "the blocked SYN to :23 hit drop-telnet" "$SOCK" drop-telnet "$b"
expect_tcp_open "hostA -> hostB:9000 passes (default permit)" $T-a 10.0.5.10 9000

section "tcp-flags syn,!ack: a bare SYN is denied, SYN+ACK passes"
b=$(acl_hits "$SOCK" drop-synflood); scapy_send synflood; expect_acl_hit "bare SYN to :7777 hits drop-synflood" "$SOCK" drop-synflood "$b"
h=$(acl_hits "$SOCK" drop-synflood); scapy_send synack
sleep 0.3
n=$(acl_hits "$SOCK" drop-synflood)
[ "$n" = "$h" ] && pass "SYN+ACK to :7777 does NOT hit drop-synflood (established passes)" || fail "SYN+ACK wrongly matched syn,!ack ($h -> $n)"

section "icmp-type 8: echo request blocked (ping fails)"
b=$(acl_hits "$SOCK" drop-ping)
expect_noping "hostA -> hostB ping blocked by drop-ping" $T-a 10.0.5.10
expect_acl_hit "the blocked echo hit drop-ping" "$SOCK" drop-ping "$b"

section "reject: sender receives an ICMP admin-prohibited"
RCAP="$RUNDIR/a.pcap"; capture $T-a eth0 "icmp" "$RCAP"
scapy_send reject
sleep 0.4; stop_capture
pcap_has "reject-8080 returns an ICMP unreachable/prohibited" "$RCAP" "unreachable|prohibited"
b=$(acl_hits "$SOCK" reject-8080); scapy_send reject; expect_acl_hit "the rejected SYN hit reject-8080" "$SOCK" reject-8080 "$b"

section "family inet6: ICMPv6 echo blocked, v6 UDP passes"
b=$(acl_hits "$SOCK" drop-icmp6); scapy_send icmp6; expect_acl_hit "ICMPv6 echo hits drop-icmp6" "$SOCK" drop-icmp6 "$b"
expect_noping6 "hostA -> hostB ping6 blocked by drop-icmp6" $T-a 2001:db8:5::10
C6="$RUNDIR/b6.pcap"; capture $T-b eth0 "ip6 and udp port 9999" "$C6"; scapy_send udp6; stop_capture
pcap_has "IPv6 UDP reaches hostB (default permit)" "$C6" "> 2001:db8:5::10\.9999"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
