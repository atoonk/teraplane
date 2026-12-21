#!/usr/bin/env bash
# 206 — regression guard for the round-8 static-ARP-immunity fix (#177). Making STATIC neighbors immune
# to override must not break ordinary DYNAMIC ARP learning: a dynamically-learned entry must still update
# when a host legitimately moves (new NIC / MAC) and announces itself with a gratuitous ARP. This learns
# hostB's MAC by forwarding, changes hostB's MAC, and confirms teraplane re-learns the new MAC and keeps
# forwarding - the exact update a static entry (correctly) refuses.
#
#   hostA 10.0.0.10 ─ e206a teraplane e206b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e206
SOCK="$RUNDIR/$T.sock"
nbmac() { rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
for n in (d if isinstance(d,list) else d.get('neighbors',[])):
    if '10.9.0.10' in json.dumps(n): print(n.get('mac',n.get('MAC',''))); break" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "baseline: hostA -> hostB forwards (teraplane learns hostB's MAC)" $T-a 10.9.0.10
orig=$(nbmac)
[ -n "$orig" ] && pass "teraplane dynamically learned hostB's neighbor ($orig)" || fail "no dynamic neighbor for hostB"

section "hostB legitimately moves to a new MAC and announces it (gratuitous ARP)"
NEW=02:aa:bb:cc:dd:ee
# The MAC changes with the link up, as a failover announcement does. A carrier flap is a different
# case: teraplane then forgets what it learned on the port, and a later announcement has nothing to update.
innns $T-b ip link set eth0 address $NEW
# gratuitous ARP: "who has 10.9.0.10" announced from the new MAC
innns $T-b python3 -c "from scapy.all import *; sendp(Ether(src='$NEW',dst='ff:ff:ff:ff:ff:ff')/ARP(op=2,psrc='10.9.0.10',pdst='10.9.0.10',hwsrc='$NEW'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.6

section "the dynamic entry re-learned the new MAC and forwarding continues"
now=$(nbmac)
info "hostB neighbor MAC: was $orig, now $now"
[ "$now" = "$NEW" ] && pass "teraplane re-learned hostB's new MAC dynamically (dynamic learning intact)" || fail "dynamic ARP did not update to the new MAC (got '$now')"
[ "$now" != "$orig" ] && pass "the entry actually changed (not a stale read)" || fail "the neighbor MAC did not change"
expect_ping "hostA -> hostB still forwards after the move" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
