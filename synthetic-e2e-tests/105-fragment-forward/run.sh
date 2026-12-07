#!/usr/bin/env bash
# 105 — forwarding PRE-fragmented traffic. Teraplane does not reassemble, but it must
# FORWARD IP fragments: each fragment is an independent IP packet routed by its addresses.
# A large (no-DF) ping that the sender fragments must traverse the router and be
# reassembled at the far host — including the non-first fragment (which has no L4 header and
# must not be dropped for lacking a port).
#
#   hostA 10.0.0.10 ─ e105a teraplane e105b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e105
SOCK="$RUNDIR/$T.sock"

section "Topology (standard 1500 MTU)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1

section "a large ping the sender fragments traverses the router and reassembles"
# 2000 bytes > 1500 MTU -> the sender fragments into 2; teraplane forwards both; hostB reassembles
OUT=$(innns $T-a ping -c3 -i0.3 -W2 -s 2000 10.0.1.10 2>&1)
echo "$OUT" | grep -qE " 0% packet loss| [123] received" && pass "the fragmented 2000-byte ping succeeded end-to-end" || fail "fragmented ping failed: $(echo "$OUT" | tail -2)"

section "both fragments were forwarded to hostB (incl. the non-first, L4-less fragment)"
CAP="$RUNDIR/frag.pcap"; capture $T-b eth0 "icmp or (ip[6:2] & 0x3fff != 0)" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 -s 2000 10.0.1.10 >/dev/null 2>&1
sleep 0.4; stop_capture
nfrag=$(tcpdump -n -v -r "$CAP" 2>/dev/null | grep -icE "flags \[\+\]|offset [1-9]|frag ")
info "fragment-bearing packets seen at hostB: $nfrag"
[ "${nfrag:-0}" -ge 2 ] && pass "multiple fragments were forwarded to hostB (not reassembled by the router)" || fail "fragments not forwarded ($nfrag)"

section "a scapy-crafted NON-FIRST fragment is forwarded by IP address (no port needed)"
CAP2="$RUNDIR/nf.pcap"; capture $T-b eth0 "ip proto 17" "$CAP2"
# a bare non-first fragment (offset>0, no L4 header) to hostB
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.0.1.10',proto=17,frag=10,id=4321)/Raw(load='x'*400), count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the non-first fragment reached hostB (forwarded despite having no L4 port)" "$CAP2" "10\.0\.0\.10 > 10\.0\.1\.10"

section "a fragment to an UNROUTED destination is still dropped no-route"
d0=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="no-route"{print $3}'); d0=${d0:-0}
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.88.88.88',proto=17,frag=10,id=99)/Raw(load='x'*400), count=3, verbose=0)" 2>/dev/null
sleep 0.3
d1=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="no-route"{print $3}'); d1=${d1:-0}
[ "$d1" -gt "$d0" ] && pass "an unrouted fragment is dropped no-route (routing still applies to fragments)" || fail "no-route drop did not advance ($d0 -> $d1)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
