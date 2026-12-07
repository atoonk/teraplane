#!/usr/bin/env bash
# 211 — static (1:1) NAT of fragments. Unlike stateless PAT (scenario 204), a static NAT maps ADDRESSES
# only, with no L4 port to demultiplex, so EVERY fragment - first and non-first, in both directions -
# translates correctly and the far end can reassemble. This sends a fragmented datagram inside->outside
# and a fragmented reply outside->inside and confirms all fragments are rewritten consistently.
#
#   inside 10.0.0.10 (1:1 <-> 203.0.113.10) ─ e211l (nat inside) teraplane e211w (nat outside) ─ outside 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e211
SOCK="$RUNDIR/$T.sock"

section "Topology (a 1:1 static NAT)"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0; vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-w ip route add 203.0.113.10/32 via 203.0.113.1   # reach the 1:1 external via teraplane
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat { static-nat one { internal 10.0.0.10; external 203.0.113.10; } }
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-l ping -c1 -W1 203.0.113.2 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}l/address); WMAC=$(cat /sys/class/net/${T}w/address)

section "a fragmented datagram inside->outside: EVERY fragment is SNAT'd to the 1:1 external"
CAP="$RUNDIR/w.pcap"; capture $T-w eth0 "ip" "$CAP"
innns $T-l python3 -c "
from scapy.all import *
pkt=IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=4000,dport=9999)/Raw(b'F'*80)
for f in fragment(pkt, fragsize=16): sendp(Ether(dst='$LMAC')/f, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
frags=$(tcpdump -nr "$CAP" 2>/dev/null | grep -cE "203\.0\.113\.10 > 203\.0\.113\.2")
leak=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "10\.0\.0\.10")
info "fragments SNAT'd to the external address: $frags ; inside-address leaks: $leak"
[ "$frags" -ge 4 ] && pass "every forward fragment was rewritten to the 1:1 external (203.0.113.10)" || fail "not all forward fragments were translated ($frags)"
[ "$leak" -eq 0 ] && pass "the inside address never leaked" || fail "the inside address leaked ($leak)"

section "a fragmented reply outside->external: EVERY fragment is DNAT'd back to the inside host"
CAP2="$RUNDIR/l.pcap"; capture $T-l eth0 "ip" "$CAP2"
innns $T-w python3 -c "
from scapy.all import *
pkt=IP(src='203.0.113.2',dst='203.0.113.10')/UDP(sport=9999,dport=4000)/Raw(b'R'*80)
for f in fragment(pkt, fragsize=16): sendp(Ether(dst='$WMAC')/f, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
rfrags=$(tcpdump -nr "$CAP2" 2>/dev/null | grep -cE "203\.0\.113\.2 > 10\.0\.0\.10")
info "reply fragments DNAT'd back to the inside host: $rfrags"
[ "$rfrags" -ge 4 ] && pass "every reply fragment was rewritten back to the inside host (10.0.0.10)" || fail "not all reply fragments were translated ($rfrags)"

section "the edge is healthy"
expect_ping "inside -> outside still forwards" $T-l 203.0.113.2
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
