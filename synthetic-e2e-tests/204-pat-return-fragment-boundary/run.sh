#!/usr/bin/env bash
# 204: a FRAGMENTED reply to a masquerade mapping is translated whole. Only the first fragment
# carries the L4 ports the reverse translation is keyed on, so the router remembers the first
# fragment's result for two seconds under (source, destination, table, protocol, IP
# Identification) and rewrites the later fragments of the same datagram to the same inside
# address. Nothing is reassembled. A later fragment that matches no remembered first fragment
# is not delivered to an inside host.
#
# Until 16a91b1 the later fragments matched no session and were handed to the router itself,
# so a reply larger than the path MTU never completed, and this lab pinned that as a boundary.
#
#   inside 10.0.0.10 ─ e204l (nat inside) teraplane e204w (nat outside) ─ outside 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e204
SOCK="$RUNDIR/$T.sock"

section "Topology (a masquerading edge)"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0; vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-l ping -c1 -W1 203.0.113.2 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}l/address); WMAC=$(cat /sys/class/net/${T}w/address)

section "establish a masquerade session and learn its external port"
innns $T-l python3 -c "from scapy.all import *; sendp([Ether(dst='$LMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=40000,dport=9999)/Raw(b'req')]*3, iface='eth0', inter=0.05, verbose=0)" 2>/dev/null
sleep 0.4
EXTP=$(rc "$SOCK" -json show nat sessions 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin)
for s in (d if isinstance(d,list) else d.get('sessions',[])):
    if '10.0.0.10:40000' in json.dumps(s) and '203.0.113.2' in json.dumps(s):
        print(s.get('external',s.get('External','')).rsplit(':',1)[-1]); break" 2>/dev/null)
[ -n "$EXTP" ] && pass "a masquerade session exists (external port $EXTP)" || { fail "no masquerade session / external port"; finish; exit 1; }

section "baseline: an UN-fragmented reply is un-NAT'd back to the inside host"
CAP="$RUNDIR/whole.pcap"; capture $T-l eth0 "udp" "$CAP"
innns $T-w python3 -c "from scapy.all import *; sendp([Ether(dst='$WMAC')/IP(src='203.0.113.2',dst='203.0.113.1')/UDP(sport=9999,dport=$EXTP)/Raw(b'R'*40)]*3, iface='eth0', inter=0.05, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
whole=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "203\.0\.113\.2\.9999 > 10\.0\.0\.10\.40000")
[ "$whole" -ge 1 ] && pass "the un-fragmented reply was translated back to 10.0.0.10:40000 ($whole)" || fail "the whole reply did not return ($whole)"

section "a FRAGMENTED reply: every fragment follows the first one's translation"
CAP2="$RUNDIR/frag.pcap"; capture $T-l eth0 "ip" "$CAP2"
innns $T-w python3 -c "
from scapy.all import *
# 72 bytes of UDP in 16-byte fragments: five fragments, only the first carries the ports
pkt=IP(src='203.0.113.2',dst='203.0.113.1',id=0x2040)/UDP(sport=9999,dport=$EXTP)/Raw(b'Z'*64)
for f in fragment(pkt, fragsize=16): sendp(Ether(dst='$WMAC')/f, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
dec=$(tcpdump -nr "$CAP2" 2>/dev/null)
first=$(grep -cE "203\.0\.113\.2\.9999 > 10\.0\.0\.10\.40000" <<<"$dec")
all=$(grep -cE "203\.0\.113\.2.* > 10\.0\.0\.10" <<<"$dec")
undemuxed=$(grep -cE "203\.0\.113\.2.* > 203\.0\.113\.1" <<<"$dec")
info "fragments reaching the inside host: $all (first, with ports: $first); still addressed to the external: $undemuxed"
[ "$first" = 1 ] && pass "the first fragment (with ports) was translated to 10.0.0.10:40000" || fail "first fragments translated: $first, want 1: $dec"
[ "$all" = 5 ] && pass "all 5 fragments reached the inside host at its own address" || fail "$all of 5 fragments reached the inside host: $dec"
[ "$undemuxed" = 0 ] && pass "no fragment left the router still addressed to the external address" || fail "$undemuxed fragments left untranslated"

section "a later fragment with no first fragment is not delivered inside"
CAP4="$RUNDIR/orphan.pcap"; capture $T-l eth0 "ip and src host 203.0.113.2" "$CAP4"
innns $T-w python3 -c "
from scapy.all import *
# offset 16, a datagram whose first fragment the router never saw
sendp([Ether(dst='$WMAC')/IP(src='203.0.113.2',dst='203.0.113.1',id=0x7777,frag=2,proto=17)/Raw(b'O'*16)]*3, iface='eth0', inter=0.05, verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
orphan=$(tcpdump -nr "$CAP4" 2>/dev/null | grep -c "203\.0\.113\.2")
[ "$orphan" = 0 ] && pass "the orphan fragments did not reach the inside segment" || fail "$orphan orphan fragments reached the inside segment"

section "real clients: a reply larger than the MTU completes"
if out=$(innns $T-l ping -s 3000 -c2 -W2 203.0.113.2 2>&1) && grep -q " 0% packet loss" <<<"$out"; then
	pass "ping -s 3000 through the masquerade gets both replies"
else fail "ping -s 3000: $out"; fi
innns $T-w python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('203.0.113.2',9998)); s.settimeout(10)
d,a=s.recvfrom(100); s.sendto(b'Z'*3000,a)" 2>/dev/null &
SRV=$!; _PIDS+=("$SRV")
udp_listening() { innns $T-w ss -uln 2>/dev/null | grep -q ":9998 "; }
wait_for 5 udp_listening
got=$(innns $T-l python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(b'req',('203.0.113.2',9998))
try: print(len(s.recvfrom(65535)[0]))
except Exception as e: print('nothing:',e)" 2>&1)
wait "$SRV" 2>/dev/null
[ "$got" = 3000 ] && pass "a 3000-byte UDP reply to the mapping is reassembled by the inside host" || fail "the inside socket received '$got', want 3000 bytes"

section "the edge is healthy and forward-path fragmentation still works"
CAP3="$RUNDIR/fwd.pcap"; capture $T-w eth0 "ip" "$CAP3"
innns $T-l python3 -c "
from scapy.all import *
pkt=IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=40000,dport=9999)/Raw(b'Q'*64)
for f in fragment(pkt, fragsize=16): sendp(Ether(dst='$LMAC')/f, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
fwd=$(tcpdump -nr "$CAP3" 2>/dev/null | grep -cE "203\.0\.113\.1.* > 203\.0\.113\.2")
[ "$fwd" -ge 2 ] && pass "all forward fragments are masqueraded consistently to the external address ($fwd)" || fail "forward-path fragmentation broke ($fwd)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
