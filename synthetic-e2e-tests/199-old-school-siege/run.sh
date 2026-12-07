#!/usr/bin/env bash
# 199 — a concurrent old-school attack barrage that specifically validates this round's two FIXES
# plus the classic defenses, all at once. While a legitimate flow runs, an attacker simultaneously
# tries: (1) the RFC 1858 tiny-fragment tcp-flags evasion, (2) static-ARP cache poisoning of the
# pinned next-hop, (3) malformed IP headers, and (4) an ACK-scan. Every defense must hold together:
# the tiny fragment fails closed, the static next-hop is NOT poisoned (traffic stays on the real
# path), malformed packets are dropped, and the legit flow + management API are never disturbed.
#
#   hostA 10.0.0.10 ─ e199a (guard) teraplane e199b ─ hostB 10.9.0.2 (static; owns 10.20.0.0/24) + attacker
source "$(dirname "$0")/../lib/common.sh"
T=e199
SOCK="$RUNDIR/$T.sock"
ctr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v k="$1" '$1=="drop" && $2==k{print $3+0}'; }
nbmac() { rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
for n in (d if isinstance(d,list) else d.get('neighbors',[])):
    if '10.9.0.2' in json.dumps(n): print(n.get('mac',n.get('MAC',''))); break" 2>/dev/null; }

section "Topology (a filtered edge with a statically-pinned next-hop)"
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
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
acl {
    filter guard {
        term no-syn22 { protocol tcp; destination-port 22; tcp-flags "syn,!ack"; count blk-syn; action deny; }
        default-action permit;
    }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $BMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address); GBMAC=$(cat /sys/class/net/${T}b/address)
expect_ping "baseline: hostA -> 10.20.0.10 via the pinned next-hop" $T-a 10.20.0.10

section "unleash the concurrent barrage for ~5s under a live legit flow"
before_mac=$(nbmac); tf0=$(ctr tiny-fragment); bc0=$(ctr bad-checksum)
innns $T-a ping -i0.1 -q 10.20.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
end=$((SECONDS+5))
( while [ $SECONDS -lt $end ]; do
	# (1) tiny-fragment tcp-flags evasion
	innns $T-a python3 -c "from scapy.all import *
pkt=IP(src='10.0.0.10',dst='10.9.0.10',proto=6)/TCP(sport=1,dport=22,flags='S',seq=1)/Raw(b'x'*8)
for f in fragment(pkt, fragsize=8): sendp(Ether(dst='$IMAC')/f, iface='eth0', verbose=0)" 2>/dev/null
	# (3) malformed headers
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(dst='10.9.0.10',chksum=0xdead)/UDP(dport=9)/Raw(b'A'*20)]*3, iface='eth0', verbose=0)" 2>/dev/null
	# (4) ACK-scan (forwarded, but harmless)
	innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=22,flags='A'), iface='eth0', verbose=0)" 2>/dev/null
done ) &
GEN=$!
# (2) static-ARP poisoning attempts, from hostB's port
( while [ $SECONDS -lt $end ]; do
	innns $T-b python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src='de:ad:be:ef:00:09')/ARP(op=2,psrc='10.9.0.2',pdst='10.9.0.2',hwsrc='de:ad:be:ef:00:09'), iface='eth0', verbose=0)" 2>/dev/null
	sleep 0.2
done ) &
POI=$!
apiok=0; while [ $SECONDS -lt $end ]; do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.3; done
wait $GEN $POI 2>/dev/null
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null

section "every defense held simultaneously"
[ "$(ctr tiny-fragment)" -gt "${tf0:-0}" ] && pass "the tiny-fragment SYN evasion was FAILED CLOSED (fix #1 held)" || fail "the tiny-fragment evasion was not failed closed"
[ "$(nbmac)" = "$before_mac" ] && [ "$(nbmac)" != "de:ad:be:ef:00:09" ] && pass "the static next-hop was NOT poisoned (fix #2 held: $before_mac)" || fail "the static ARP was poisoned"
[ "$(ctr bad-checksum)" -gt "${bc0:-0}" ] && pass "the malformed packets were dropped and counted" || fail "malformed packets not dropped"
[ "$apiok" -ge 12 ] && pass "the management API stayed responsive throughout the barrage ($apiok polls)" || fail "the API stalled under the barrage ($apiok)"

section "the legit flow and the box are intact"
expect_ping "hostA -> 10.20.0.10 still forwards on the real (un-poisoned) path" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero after the full barrage"; fi
finish
