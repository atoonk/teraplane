#!/usr/bin/env bash
# 200 — the round-8 grand finale: a realistic hardened internet edge that keeps doing its day job while
# a sustained old-school barrage runs against it. The edge masquerades an inside LAN out to the WAN,
# guards the WAN port with a BCP 38 bogon filter + a tiny-fragment-safe tcp-flags term + a telnet block,
# and pins its WAN gateway with a static neighbor. Under a continuous mix of spoofed bogons, the RFC 1858
# tiny-fragment SYN evasion, telnet probes, malformed headers, and ARP poisoning, the inside host must
# keep browsing the WAN (masqueraded, correct external source), every defense must hold, and the box must
# stay panic-free with a responsive API. This is the whole round's hardening exercised as one edge.
#
#   inside 10.0.0.10 ─ e200l (nat inside) teraplane e200w (nat outside, wan-in) ─ wan/attacker 203.0.113.2 (http:80, static)
source "$(dirname "$0")/../lib/common.sh"
T=e200
SOCK="$RUNDIR/$T.sock"
ctr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v k="$1" '$1=="drop" && $2==k{print $3+0}'; }
nbmac() { rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
for n in (d if isinstance(d,list) else d.get('neighbors',[])):
    if '203.0.113.2' in json.dumps(n): print(n.get('mac',n.get('MAC',''))); break" 2>/dev/null; }

section "Topology (a hardened WAN edge: masquerade + bogon filter + static gateway)"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0; vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
WMAC=$(innns $T-w cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; ingress-acl wan-in; }
}
acl {
    filter wan-in {
        term bogon-rfc1918 { source 10.0.0.0/8;     count b10;  action deny; }
        term bogon-loop    { source 127.0.0.0/8;     count b127; action deny; }
        term bogon-doc     { source 192.0.2.0/24;    count bdoc; action deny; }
        term no-telnet     { protocol tcp; destination-port 23; count tel; action deny; }
        term no-syn22      { protocol tcp; destination-port 22; tcp-flags "syn,!ack"; count syn22; action deny; }
        default-action permit;
    }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing {
    table main {
    }
    neighbor 203.0.113.2 $WMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-w 203.0.113.2 80 "wan"
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}l/address)

section "baseline: the inside host browses the WAN, masqueraded behind the edge address"
expect_http "inside 10.0.0.10 reaches the WAN server through the edge" $T-l 203.0.113.2 80
CAP="$RUNDIR/src.pcap"; capture $T-w eth0 "tcp port 80" "$CAP"
innns $T-l bash -c "echo | timeout 2 curl -s -o /dev/null http://203.0.113.2/ 2>/dev/null; curl -s -o /dev/null --max-time 2 http://203.0.113.2/ 2>/dev/null"
sleep 0.4; stop_capture
pcap_has "the inside host appears on the WAN as the edge address (masqueraded)" "$CAP" "203\.0\.113\.1\.[0-9]+ > 203\.0\.113\.2\.80"
pcap_lacks "the inside RFC1918 address never leaks onto the WAN" "$CAP" "10\.0\.0\.10"

section "unleash a sustained ~6s barrage while the inside host keeps browsing"
before_mac=$(nbmac); tf0=$(ctr tiny-fragment); bc0=$(ctr bad-checksum)
b10_0=$(acl_hits "$SOCK" bogon-rfc1918); tel0=$(acl_hits "$SOCK" no-telnet)
( end=$((SECONDS+6)); while [ $SECONDS -lt $end ]; do innns $T-l bash -c "curl -s -o /dev/null --max-time 2 http://203.0.113.2/ 2>/dev/null"; done ) & BROWSE=$!
( end=$((SECONDS+6)); while [ $SECONDS -lt $end ]; do
	innns $T-w python3 -c "from scapy.all import *
M='$(cat /sys/class/net/${T}w/address)'  # the edge's WAN port
sendp([Ether(dst=M)/IP(src='10.9.9.9',dst='10.0.0.10')/ICMP()]*2, iface='eth0', verbose=0)                       # bogon rfc1918 source
sendp([Ether(dst=M)/IP(src='203.0.113.2',dst='10.0.0.10')/TCP(sport=1,dport=23,flags='S')]*2, iface='eth0', verbose=0)  # telnet
p=IP(src='203.0.113.2',dst='10.0.0.10',proto=6)/TCP(sport=1,dport=22,flags='S',seq=1)/Raw(b'x'*8)
for f in fragment(p, fragsize=8): sendp(Ether(dst=M)/f, iface='eth0', verbose=0)                                  # tiny-fragment evasion
sendp([Ether(dst=M)/IP(dst='10.0.0.10',chksum=0xbeef)/UDP(dport=9)/Raw(b'A'*20)]*2, iface='eth0', verbose=0)      # malformed
sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src='de:ad:be:ef:02:00')/ARP(op=2,psrc='203.0.113.2',pdst='203.0.113.2',hwsrc='de:ad:be:ef:02:00'), iface='eth0', verbose=0)  # ARP poison
" 2>/dev/null; sleep 0.15
done ) & GEN=$!
apiok=0; end=$((SECONDS+6)); while [ $SECONDS -lt $end ]; do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.3; done
wait $GEN $BROWSE 2>/dev/null

section "the edge kept serving and every defense held together"
expect_http "the inside host is STILL browsing the WAN mid-barrage" $T-l 203.0.113.2 80
[ "$(acl_hits "$SOCK" bogon-rfc1918)" -gt "${b10_0:-0}" ] && pass "spoofed RFC1918 bogons were dropped by the BCP38 filter" || fail "bogons not filtered"
[ "$(acl_hits "$SOCK" no-telnet)" -gt "${tel0:-0}" ]     && pass "telnet probes were denied" || fail "telnet not denied"
[ "$(ctr tiny-fragment)" -gt "${tf0:-0}" ]                && pass "the RFC 1858 tiny-fragment SYN evasion was failed closed" || fail "tiny-fragment not failed closed"
[ "$(ctr bad-checksum)" -gt "${bc0:-0}" ]                 && pass "malformed packets were dropped" || fail "malformed not dropped"
[ "$(nbmac)" = "$before_mac" ] && [ "$(nbmac)" != "de:ad:be:ef:02:00" ] && pass "the static WAN gateway was NOT poisoned ($before_mac)" || fail "static ARP poisoned"
[ "$apiok" -ge 15 ] && pass "the management API stayed responsive throughout ($apiok polls)" || fail "the API stalled ($apiok)"

section "the hardened edge is intact"
expect_ping "inside host still reaches its gateway" $T-l 10.0.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero — 200 scenarios, the edge stands"; fi
finish
