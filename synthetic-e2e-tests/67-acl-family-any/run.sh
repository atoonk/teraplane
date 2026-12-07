#!/usr/bin/env bash
# 67 — ACL address families. An address-less term (or an explicit `family any`) matches
# BOTH IPv4 and IPv6; a `family inet` term matches only v4 and `family inet6` only v6.
# One term can thus block a port across both stacks, while family-pinned terms stay
# stack-specific. Proven with dual-stack traffic to three ports.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e67a (ingress-acl guard) teraplane e67b ─ hostB 10.0.1.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e67
SOCK="$RUNDIR/$T.sock"
D4=10.0.1.10; D6=2001:db8:b::10
s4() { innns $T-a python3 -c "from scapy.all import *; send(IP(dst='$D4')/TCP(dport=$1,flags='S'), count=3, verbose=0)" 2>/dev/null; }
s6() { innns $T-a python3 -c "from scapy.all import *; send(IPv6(dst='$D6')/TCP(dport=$1,flags='S'), count=3, verbose=0)" 2>/dev/null; }

section "Topology (dual-stack)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:b::1/64; }
}
acl { filter guard {
    term any23  { protocol tcp; destination-port 23; action deny; }               # no address -> both families
    term anyany { family any; protocol tcp; destination-port 24; action deny; }    # explicit family any
    term v4only { family inet;  protocol tcp; destination-port 25; action deny; }
    term v6only { family inet6; protocol tcp; destination-port 26; action deny; }
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1; _ping $T-b -6 2001:db8:a::10 >/dev/null 2>&1

section "an address-less term blocks a port on BOTH stacks"
b=$(acl_hits "$SOCK" any23); s4 23; s6 23
h=$(acl_hits "$SOCK" any23)
[ "$h" -ge $((b+6)) ] && pass "any23 fired for both the v4 AND the v6 SYN ($b -> $h)" || fail "any23 did not catch both families ($b -> $h)"

section "an explicit family-any term also blocks both stacks"
b=$(acl_hits "$SOCK" anyany); s4 24; s6 24
h=$(acl_hits "$SOCK" anyany)
[ "$h" -ge $((b+6)) ] && pass "family-any term fired for both families ($b -> $h)" || fail "family any missed a stack ($b -> $h)"

section "a family inet term matches ONLY IPv4"
b4=$(acl_hits "$SOCK" v4only); s4 25; s6 25; sleep 0.3
h4=$(acl_hits "$SOCK" v4only)
[ "$h4" -ge $((b4+3)) ] && pass "v4only fired for the v4 SYN" || fail "v4only missed v4"
[ "$h4" -le $((b4+3)) ] && pass "v4only did NOT fire for the v6 SYN (stack-pinned)" || fail "v4only wrongly matched v6"

section "a family inet6 term matches ONLY IPv6"
b6=$(acl_hits "$SOCK" v6only); s4 26; s6 26; sleep 0.3
h6=$(acl_hits "$SOCK" v6only)
[ "$h6" -ge $((b6+3)) ] && pass "v6only fired for the v6 SYN" || fail "v6only missed v6"
[ "$h6" -le $((b6+3)) ] && pass "v6only did NOT fire for the v4 SYN (stack-pinned)" || fail "v6only wrongly matched v4"

section "unmatched dual-stack traffic still passes"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "tcp port 80" "$CAP"
s4 80; s6 80; sleep 0.3; stop_capture
pcap_has "an unmatched v4 SYN reaches hostB" "$CAP" "> 10\.0\.1\.10\.80"
pcap_has "an unmatched v6 SYN reaches hostB" "$CAP" "> 2001:db8:b::10\.80"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
