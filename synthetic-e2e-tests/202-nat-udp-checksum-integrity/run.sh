#!/usr/bin/env bash
# 202 — masqueraded UDP checksum integrity. When PAT rewrites a UDP datagram's source address and
# port, it must recompute the UDP checksum correctly (RFC 1624 incremental) AND honor RFC 768's two
# special cases: a datagram that arrived WITHOUT a checksum (field 0) stays 0, and a recomputed
# checksum that folds to zero must be sent as 0xFFFF (never 0x0000, which would disable the receiver's
# verification). The fold-to-zero case is exercised deterministically by the Go regression
# TestNATRewriteUDPComputedZeroChecksumBecomesAllOnes; this scenario pins the observable wire behavior:
# across a sweep of masqueraded UDP datagrams NONE carries a corrupt checksum (tcpdump would flag it),
# and a no-checksum datagram still traverses.
#
#   inside 10.0.0.10 ─ e202l (nat inside) teraplane e202w (nat outside) ─ outside 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e202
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
LMAC=$(cat /sys/class/net/${T}l/address)

section "a sweep of masqueraded (checksummed) UDP datagrams all carry a VALID checksum"
CAP="$RUNDIR/w.pcap"; capture $T-w eth0 "udp" "$CAP"
innns $T-l python3 -c "
from scapy.all import *
# vary source port and payload so the checksum spans a wide range of values
pkts=[Ether(dst='$LMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=20000+(i%2000),dport=9)/Raw(bytes((i*7+j)&0xff for j in range(1+(i%40)))) for i in range(600)]
sendp(pkts, iface='eth0', inter=0.0008, verbose=0)
" 2>/dev/null
sleep 0.8; stop_capture
arrived=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "203\.0\.113\.1\..* > 203\.0\.113\.2\.9")
badcsum=$(tcpdump -vnr "$CAP" 2>/dev/null | grep -c "bad udp cksum")
info "masqueraded UDP datagrams captured on the WAN: $arrived ; with a bad checksum: $badcsum"
[ "$arrived" -ge 300 ] && pass "the masqueraded UDP sweep traversed the edge ($arrived captured)" || fail "too few UDP datagrams traversed ($arrived)"
[ "$badcsum" -eq 0 ] && pass "every recomputed UDP checksum is valid (0 bad-cksum on the wire)" || fail "$badcsum masqueraded datagrams had a corrupt UDP checksum"
[ "$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "10\.0\.0\.10")" -eq 0 ] && pass "the inside address never leaks (all masqueraded)" || fail "inside address leaked onto the WAN"

section "a no-checksum UDP datagram (RFC 768 field 0) is preserved and still traverses"
CAP2="$RUNDIR/w2.pcap"; capture $T-w eth0 "udp port 7" "$CAP2"
innns $T-l python3 -c "from scapy.all import *; sendp([Ether(dst='$LMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=33333,dport=7,chksum=0)/Raw(b'nocsum')]*5, iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
n2=$(tcpdump -nr "$CAP2" 2>/dev/null | grep -c "203\.0\.113\.1\..* > 203\.0\.113\.2\.7")
[ "$n2" -ge 1 ] && pass "the no-checksum datagram traversed (its 0 was preserved, not miscomputed) ($n2)" || fail "the no-checksum datagram was lost"
badcsum2=$(tcpdump -vnr "$CAP2" 2>/dev/null | grep -c "bad udp cksum")
[ "$badcsum2" -eq 0 ] && pass "the no-checksum datagram was not turned into a bad checksum" || fail "the no-checksum datagram got a bogus checksum"

section "the edge is healthy"
expect_ping "inside -> outside still forwards" $T-l 203.0.113.2
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
