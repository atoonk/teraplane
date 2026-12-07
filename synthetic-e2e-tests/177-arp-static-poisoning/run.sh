#!/usr/bin/env bash
# 177 — static-ARP anti-spoofing (a real bug this suite found, now fixed). A statically-configured
# neighbor exists precisely so its MAC cannot be spoofed. Before the fix, a single gratuitous ARP
# claiming the pinned IP with an attacker's MAC OVERWROTE the static entry (it stayed "static" but
# pointed at the attacker), redirecting the pinned next-hop's traffic - classic ARP cache poisoning
# that a static entry is supposed to prevent. The fix: a static neighbor is IMMUNE to dynamically
# learned changes; only an explicit config change moves it. Ordinary dynamic learning is unaffected.
#
#   hostA 10.0.0.10 ─ e177a teraplane e177b ─ hostB 10.9.0.2 (static neighbor; owns 10.20.0.0/24)
source "$(dirname "$0")/../lib/common.sh"
T=e177
SOCK="$RUNDIR/$T.sock"
nbmac() { rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
ns=d if isinstance(d,list) else d.get('neighbors',[])
for n in ns:
    if '$1' in json.dumps(n): print(n.get('mac',n.get('MAC',''))); break" 2>/dev/null; }

section "Topology (a pinned static next-hop)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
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
        route 10.20.0.0/24 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $BMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "baseline: the pinned static next-hop forwards"
before=$(nbmac 10.9.0.2)
info "static neighbor 10.9.0.2 -> $before (legit $BMAC)"
expect_show "10.9.0.2 is a STATIC neighbor" "$SOCK" "10.9.0.2.*static|static.*10.9.0.2" -- show neighbors
expect_ping "hostA -> 10.20.0.10 via the static next-hop" $T-a 10.20.0.10

section "ATTACK: a spoofed gratuitous ARP tries to hijack the pinned next-hop"
innns $T-b python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src='de:ad:be:ef:00:01')/ARP(op=2,psrc='10.9.0.2',pdst='10.9.0.2',hwsrc='de:ad:be:ef:00:01'), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.4
after=$(nbmac 10.9.0.2)
info "static neighbor 10.9.0.2 after the attack -> $after"

section "the static entry is IMMUNE: MAC unchanged, next-hop not hijacked"
[ "$after" = "$before" ] && [ "$after" != "de:ad:be:ef:00:01" ] && pass "the static neighbor's MAC was NOT overwritten by the spoofed ARP" || fail "the static entry was poisoned ($before -> $after)"
expect_ping "hostA -> 10.20.0.10 still forwards to the real host (not the attacker)" $T-a 10.20.0.10

section "the fix is targeted: ordinary dynamic learning still works"
expect_show "teraplane still learns dynamic neighbors (hostA is 'learned')" "$SOCK" "10.0.0.10.*learned|learned.*10.0.0.10" -- show neighbors
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
