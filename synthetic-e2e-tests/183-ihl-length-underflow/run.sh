#!/usr/bin/env bash
# 183 — header-length / total-length underflow. Classic crafted-header attacks set the IHL below 5
# (a header shorter than the mandatory 20 bytes) or a total-length smaller than the header, hoping a
# router computes a negative/huge L4 offset and reads out of bounds. teraplane rejects both at ingress
# BEFORE any feature runs: it accepts only the canonical 0x45 first byte (version 4, IHL 5), and
# requires total-length in [20, frame]. So the ACL/NAT offset math (ihl*4) is provably safe. This
# pins that malformed lengths can never drive an out-of-bounds read; they are counted drops.
#
#   hostA 10.0.0.10 ─ e183a teraplane e183b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e183
SOCK="$RUNDIR/$T.sock"
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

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
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "an IHL below 5 (header shorter than 20 bytes) is rejected"
CAP="$RUNDIR/ihl.pcap"; capture $T-b eth0 "ip" "$CAP"; d0=$(drops)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(ihl=4,dst='10.9.0.10')/Raw(b'x'*16), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the IHL<5 packet did not reach hostB" "$CAP" "10\.9\.0\.10"
[ "$(drops)" -gt "$d0" ] && pass "the IHL<5 packet was rejected and counted" || fail "no drop for IHL<5"

section "a total-length smaller than the header is rejected"
CAP2="$RUNDIR/len.pcap"; capture $T-b eth0 "ip" "$CAP2"; d1=$(drops)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(len=10,dst='10.9.0.10')/UDP(dport=9)/Raw(b'y'*20), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the short-total-length packet did not reach hostB" "$CAP2" "10\.9\.0\.10"
[ "$(drops)" -gt "$d1" ] && pass "the short-total-length packet was rejected and counted" || fail "no drop for short total-length"

section "a canonical packet on the same path is forwarded (rejections are specific)"
CAP3="$RUNDIR/ok.pcap"; capture $T-b eth0 "udp port 9" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10')/UDP(sport=1,dport=9)/Raw(b'ok'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "a well-formed packet IS forwarded" "$CAP3" "10\.0\.0\.10\.1 > 10\.9\.0\.10\.9"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
