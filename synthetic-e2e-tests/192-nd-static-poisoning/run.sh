#!/usr/bin/env bash
# 192 — the IPv6 twin of the static-ARP anti-spoofing fix (177). A statically-configured IPv6
# neighbor must not have its MAC overwritten by a spoofed unsolicited Neighbor Advertisement. Before
# the fix a single crafted NA could redirect a pinned v6 next-hop to an attacker; now static ND
# entries are immune to dynamic override (only a config change moves them). This pins the ND half of
# neighbor6Update, so v6 static-neighbor anti-spoofing actually holds.
#
#   hostA 2001:db8:a::10 ─ e192a teraplane e192b ─ hostB 2001:db8:b::2 (static; owns 2001:db8:c::/64)
source "$(dirname "$0")/../lib/common.sh"
T=e192
SOCK="$RUNDIR/$T.sock"
nbmac() { rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
for n in (d if isinstance(d,list) else d.get('neighbors',[])):
    if '2001:db8:b::2' in json.dumps(n): print(n.get('mac',n.get('MAC',''))); break" 2>/dev/null; }

section "Topology (a pinned static v6 next-hop)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::2/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
innns $T-b ip -6 addr add 2001:db8:c::10/64 dev eth0 nodad
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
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
        route 2001:db8:c::/64 { next-hop 2001:db8:b::2; }
    }
    neighbor 2001:db8:b::2 $BMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1; innns $T-b ping6 -c1 -W1 2001:db8:b::1 >/dev/null 2>&1
GBMAC=$(cat /sys/class/net/${T}b/address)

section "baseline: the pinned static v6 next-hop forwards"
before=$(nbmac); info "static neighbor 2001:db8:b::2 -> $before"
expect_ping6 "hostA -> 2001:db8:c::10 via the static v6 next-hop" $T-a 2001:db8:c::10

section "ATTACK: a spoofed unsolicited Neighbor Advertisement tries to hijack the pinned entry"
innns $T-b python3 -c "from scapy.all import *; sendp(Ether(dst='$GBMAC',src='de:ad:be:ef:00:02')/IPv6(src='2001:db8:b::2',dst='2001:db8:b::1',hlim=255)/ICMPv6ND_NA(tgt='2001:db8:b::2',R=0,S=0,O=1)/ICMPv6NDOptDstLLAddr(lladdr='de:ad:be:ef:00:02'), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.4
after=$(nbmac); info "static neighbor after the attack -> $after"

section "the static v6 entry is IMMUNE"
[ "$after" = "$before" ] && [ "$after" != "de:ad:be:ef:00:02" ] && pass "the static v6 neighbor MAC was NOT overwritten by the spoofed NA" || fail "the static v6 entry was poisoned ($before -> $after)"
expect_ping6 "hostA -> 2001:db8:c::10 still forwards to the real host" $T-a 2001:db8:c::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
