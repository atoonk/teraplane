#!/usr/bin/env bash
# 197 — the Ping of Death: fragments crafted so that reassembly would exceed the 65,535-byte IP
# maximum, overflowing a 1990s reassembly buffer. teraplane never reassembles, so it forwards each
# fragment on its destination and never assembles the oversize datagram - the overflow simply cannot
# happen in the forwarding plane. Even a last fragment whose offset+length lands past 65,535 is just
# forwarded (or delivered to the endpoint host, which is responsible for rejecting it). This pins the
# immunity by construction.
#
#   hostA 10.0.0.10 ─ e197a teraplane e197b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e197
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

section "Ping-of-Death fragments (offset near 65535, so reassembly would overflow) are forwarded"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "ip and src 10.0.0.10" "$CAP"
innns $T-a python3 -c "
from scapy.all import *
# an ICMP echo first fragment, plus a last fragment placed at offset 8100*8 = 64800, whose data
# runs past the 65535 limit — a device that reassembled would overflow. teraplane just forwards them.
f0 = Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',id=0xd00d,flags='MF',frag=0,proto=1)/ICMP(type=8)/Raw(b'A'*32)
fL = Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',id=0xd00d,flags=0,frag=8100,proto=1)/Raw(b'B'*1400)
sendp([f0, fL]*5, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
n=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -cE "10\.0\.0\.10.* > 10\.9\.0\.10")
info "ping-of-death fragments forwarded: $n"
[ "$n" -ge 1 ] && pass "the oversize-reassembly fragments were forwarded (never assembled at teraplane)" || fail "no fragments forwarded"

section "the daemon is unharmed (no reassembly buffer to overflow)"
expect_ping "hostA -> hostB still works" $T-a 10.9.0.10
expect_show "the API is responsive" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (ping of death crashed teraplane)"; else pass "panics counter is zero — immune by construction"; fi
finish
