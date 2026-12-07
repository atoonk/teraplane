#!/usr/bin/env bash
# 123 — a dual-stack edge. On the SAME two ports the router masquerades IPv4 (NAT is v4-only by
# design) but routes IPv6 end-to-end with the global source preserved (no v6 NAT), and a single
# ACL filters both families independently. This is the realistic "IPv6 is end-to-end, IPv4 hides
# behind one address" edge, and it checks the two families don't interfere: v4 gets a translated
# source, v6 keeps its real source, and a v6 deny term doesn't touch v4 (and vice versa).
#
#   client 10.0.0.10 + 2001:db8::10 ─ e123c (nat inside) teraplane e123w (nat outside, egress-acl edge-out)
#     ─ wan 203.0.113.2 + 2001:db8:ff::2 ;  v4 masq 10.0.0.0/24 -> 203.0.113.1 ; v6 routed
source "$(dirname "$0")/../lib/common.sh"
T=e123
SOCK="$RUNDIR/$T.sock"

section "Topology (dual-stack client and WAN)"
nsadd $T-cl; nsadd $T-wan
vlink ${T}c $T-cl eth0; vlink ${T}w $T-wan eth0
innns $T-cl ip addr add 10.0.0.10/24 dev eth0;         innns $T-cl ip route add default via 10.0.0.1
innns $T-cl ip -6 addr add 2001:db8::10/64 dev eth0 nodad; innns $T-cl ip -6 route add default via 2001:db8::1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0;      innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip -6 addr add 2001:db8:ff::2/64 dev eth0 nodad; innns $T-wan ip -6 route add default via 2001:db8:ff::1
innns $T-wan ip -6 addr add 2001:db8:ff::9/64 dev eth0 nodad   # a real (but ACL-blocked) v6 host
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; address 2001:db8:ff::1/64; nat outside; egress-acl edge-out; }
}
acl {
    filter edge-out {
        term v6-block { family inet6; destination 2001:db8:ff::9/128; count blk-v6; action deny; }
        term v4-count { family inet; protocol icmp; count seen-v4; action permit; }
        default-action permit;
    }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-cl ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-cl ping6 -c1 -W1 2001:db8::1 >/dev/null 2>&1

section "IPv4 is masqueraded, IPv6 is routed end-to-end (the core dual-stack property)"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp or icmp6" "$CAP"
innns $T-cl ping  -c2 -i0.3 -W2 203.0.113.2   >/dev/null 2>&1
innns $T-cl ping6 -c2 -i0.3 -W2 2001:db8:ff::2 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has  "IPv4 egresses as 203.0.113.1 (masqueraded)"                 "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"
pcap_has  "IPv6 egresses with the REAL client source (not NAT'd)"      "$CAP" "2001:db8::10 > 2001:db8:ff::2"
pcap_lacks "the private IPv4 source never leaked"                      "$CAP" "10\.0\.0\.10 >"
expect_ping  "IPv4 reachability to the WAN"  $T-cl 203.0.113.2
expect_ping6 "IPv6 reachability to the WAN"  $T-cl 2001:db8:ff::2

section "the ACL filters each family independently (acl_hits keys on the term name)"
# v4 ICMP is permitted+counted by the v4-count term; the v6 deny term never touches it
[ "$(acl_hits "$SOCK" v4-count)" -gt 0 ] && pass "the v4 permit/count term saw IPv4 traffic" || fail "v4-count term recorded no hits"
# the real v6 host 2001:db8:ff::9 is reachable at L2 (ND resolves) but the egress ACL drops the echo
expect_ping6  "the permitted v6 host (::2) is reachable"                 $T-cl 2001:db8:ff::2
expect_noping6 "the v6-blocked host (::9) is dropped by the egress ACL"   $T-cl 2001:db8:ff::9
[ "$(acl_hits "$SOCK" v6-block)" -gt 0 ] && pass "the v6-block term counted the dropped v6 packets" || fail "v6-block term recorded no hits"

section "show"
expect_show "both families' connected routes are present" "$SOCK" "203.0.113.0/30|2001:db8:ff::/64" -- show routes
expect_show "show acl lists the dual-family filter"       "$SOCK" "edge-out" -- show acl
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
