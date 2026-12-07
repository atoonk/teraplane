#!/usr/bin/env bash
# 207 — the IPv6 twin of 206 and the regression guard for the round-8 static-ND-immunity fix (#192).
# Making STATIC IPv6 neighbors immune to override must not break ordinary DYNAMIC Neighbor Discovery:
# a dynamically-learned ND entry must still update when a host legitimately moves and announces its new
# link-layer address with an unsolicited Neighbor Advertisement (override flag). This learns hostB's MAC
# by forwarding, moves hostB to a new MAC, and confirms teraplane re-learns it and keeps forwarding.
#
#   hostA 2001:db8:a::10 ─ e207a teraplane e207b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e207
SOCK="$RUNDIR/$T.sock"
nbmac() { rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
for n in (d if isinstance(d,list) else d.get('neighbors',[])):
    if '2001:db8:b::10' in json.dumps(n): print(n.get('mac',n.get('MAC',''))); break" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1
expect_ping6 "baseline: hostA -> hostB forwards (teraplane learns hostB's MAC)" $T-a 2001:db8:b::10
orig=$(nbmac)
[ -n "$orig" ] && pass "teraplane dynamically learned hostB's ND entry ($orig)" || fail "no dynamic ND entry for hostB"

section "hostB legitimately moves to a new MAC and announces it (unsolicited NA, override)"
NEW=02:aa:bb:cc:dd:ef
innns $T-b ip link set eth0 down
innns $T-b ip link set eth0 address $NEW
innns $T-b sysctl -qw net.ipv6.conf.eth0.dad_transmits=0 2>/dev/null   # skip DAD delay on the re-added address
innns $T-b ip link set eth0 up
innns $T-b ip -6 addr replace 2001:db8:b::10/64 dev eth0               # link-down drops v6 addresses; restore
innns $T-b ip -6 route replace default via 2001:db8:b::1 2>/dev/null
sleep 0.5
# unsolicited Neighbor Advertisement with Override, from the new MAC, to all-nodes
innns $T-b python3 -c "from scapy.all import *
na=Ether(src='$NEW',dst='33:33:00:00:00:01')/IPv6(src='2001:db8:b::10',dst='ff02::1')/ICMPv6ND_NA(tgt='2001:db8:b::10',R=0,S=0,O=1)/ICMPv6NDOptDstLLAddr(lladdr='$NEW')
sendp(na, iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.6

section "the dynamic ND entry re-learned the new MAC and forwarding continues"
now=$(nbmac)
info "hostB ND MAC: was $orig, now $now"
[ "$now" = "$NEW" ] && pass "teraplane re-learned hostB's new MAC via ND (dynamic ND intact)" || fail "dynamic ND did not update to the new MAC (got '$now')"
[ "$now" != "$orig" ] && pass "the entry actually changed (not a stale read)" || fail "the ND MAC did not change"
expect_ping6 "hostA -> hostB still forwards after the move" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
