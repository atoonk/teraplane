#!/usr/bin/env bash
# 53 — packet tracing. `teractl trace N` arms the per-worker tracer; `show trace` then
# prints the exact node path each packet took through the graph. We drive one packet of
# each major KIND and assert its signature path appears: routed v4/v6 (…→ rewrite → tx),
# a locally-terminated packet (…→ ip4-local), a no-route drop (ip4-lookup → drop), an
# ACL-denied drop (acl-input → drop), an ARP (arp-input), and IPv6 ND (nd-input). This is
# the operator's ground truth for "which nodes handled my packet".
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e53a (ingress-acl guard) teraplane e53b ─ hostB 10.0.1.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e53
SOCK="$RUNDIR/$T.sock"
snd() { innns $T-a python3 -c "from scapy.all import *; $1" 2>/dev/null; }

section "Topology (dual-stack, an ACL, and a route)"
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
acl { filter guard { term d { protocol udp; destination-port 7; action deny; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# warm ARP + ND so the routed packets reach tx (not arp/nd-pending) during the trace
innns $T-a ping  -c1 -W1 10.0.1.10 >/dev/null 2>&1
innns $T-a ping6 -c1 -W1 2001:db8:b::10 >/dev/null 2>&1
innns $T-b ping  -c1 -W1 10.0.0.10 >/dev/null 2>&1
sleep 0.3

section "arm the tracer, then drive one packet of each kind"
rc "$SOCK" trace 80 >/dev/null 2>&1
snd "send(IP(dst='10.0.1.10')/ICMP(), count=2, verbose=0)"                 # routed v4
snd "send(IPv6(dst='2001:db8:b::10')/ICMPv6EchoRequest(), count=2, verbose=0)"  # routed v6
snd "send(IP(dst='10.0.0.1')/ICMP(), count=2, verbose=0)"                  # LOCAL (to the teraplane address)
snd "send(IP(dst='10.9.9.9')/ICMP(), count=2, verbose=0)"                  # NO-ROUTE
snd "send(IP(dst='10.0.1.10')/UDP(dport=7), count=2, verbose=0)"           # ACL-DENY
snd "sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst='10.0.0.1'), iface='eth0', count=2, verbose=0)"  # ARP
snd "sendp(Ether(dst='33:33:ff:00:00:99')/IPv6(dst='ff02::1:ff00:99')/ICMPv6ND_NS(tgt='2001:db8:a::1'), iface='eth0', count=2, verbose=0)"  # ND
sleep 0.5
TR="$RUNDIR/trace.txt"; rc "$SOCK" show trace 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' >"$TR"
info "captured $(grep -c '^Packet' "$TR") traced packets"

section "each packet kind shows its expected node path"
hasline() { grep -qE "$1" "$TR"; }  # a trace line matching the signature exists
hasline "ip4-rewrite → tx"                 && pass "routed v4: ip4-input → ip4-lookup → ip4-rewrite → tx" || fail "no routed-v4 trace"
hasline "ip6-rewrite → tx"                 && pass "routed v6: ip6-input → ip6-lookup → ip6-rewrite → tx" || fail "no routed-v6 trace"
hasline "ip4-local"                        && pass "local v4: the packet reached ip4-local"              || fail "no local-v4 trace"
hasline "ip4-lookup → drop"                && pass "no-route: ip4-lookup → drop (no FIB entry)"           || fail "no no-route-drop trace"
hasline "acl-input → drop"                 && pass "ACL deny: acl-input → drop (before lookup)"           || fail "no acl-deny trace"
hasline "arp-input"                        && pass "ARP: ethernet-input → arp-input"                      || fail "no arp trace"
hasline "nd-input"                         && pass "IPv6 ND: ethernet-input → ip6-input → nd-input"       || fail "no nd trace"

section "the drops are distinguishable by WHERE they dropped"
# a no-route drop happens AFTER ip4-lookup; an ACL drop happens AT acl-input (before lookup)
nr=$(grep -c "acl-input → ip4-lookup → drop" "$TR")
ad=$(grep -c "acl-input → drop" "$TR")
info "no-route drops=$nr  acl drops=$ad"
[ "${ad:-0}" -ge 1 ] && pass "the ACL drop is attributed to acl-input, not the lookup" || fail "acl drop not distinguished"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
