#!/usr/bin/env bash
# 222 — TCP RST transit transparency. A router forwards a TCP RST like any other segment; it must NOT
# swallow it (which would hang a peer waiting to tear down) nor originate its own RST for transit traffic.
# This forwards a RST and a RST/ACK through teraplane and confirms both arrive with the RST flag intact and a
# valid checksum, complementing the round-6 finding that teraplane never generates a RST of its own.
#
#   hostA 10.0.0.10 ─ e222a teraplane e222b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e222
SOCK="$RUNDIR/$T.sock"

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
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a RST and a RST/ACK are forwarded with the flag intact"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "tcp port 80" "$CAP"
innns $T-a python3 -c "
from scapy.all import *
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=40000,dport=80,flags='R',seq=555)]*3, iface='eth0', inter=0.02, verbose=0)
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=40001,dport=80,flags='RA',seq=555,ack=1)]*3, iface='eth0', inter=0.02, verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
dump=$(tcpdump -vnr "$CAP" 2>/dev/null)
echo "$dump" | grep -qE "10\.0\.0\.10\.40000 > 10\.9\.0\.10\.80.*Flags \[R\]" && pass "the RST was forwarded with the R flag intact" || fail "the RST was not forwarded intact"
echo "$dump" | grep -qE "10\.0\.0\.10\.40001 > 10\.9\.0\.10\.80.*Flags \[R\.\]" && pass "the RST/ACK was forwarded with the R+ACK flags intact" || fail "the RST/ACK was not forwarded intact"
[ "$(echo "$dump" | grep -c "bad cksum")" -eq 0 ] && pass "the forwarded RST segments have valid checksums" || fail "a forwarded RST has a bad checksum"

section "teraplane did not originate a RST of its own (router-silent)"
# SYN a CLOSED port on the router's OWN address: a host would answer with a RST, but teraplane (a router,
# not a host) stays silent. Capture only what is delivered TO hostA (-Q in) so we see any router reply.
CAP2="$RUNDIR/a.pcap"
ip netns exec $T-a tcpdump -ln -Q in -i eth0 -w "$CAP2" "tcp" >/dev/null 2>&1 & QA=$!
sleep 0.3
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.0.1')/TCP(sport=40002,dport=81,flags='S',seq=1)]*3, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
sleep 0.5; kill $QA 2>/dev/null; wait $QA 2>/dev/null
[ "$(tcpdump -nr "$CAP2" 2>/dev/null | grep -cE "10\.0\.0\.1\.81 > 10\.0\.0\.10.*Flags \[R")" -eq 0 ] && pass "the router did not send its own RST (silent, per design)" || fail "the router originated a RST"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
