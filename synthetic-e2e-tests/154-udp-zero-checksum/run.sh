#!/usr/bin/env bash
# 154 — UDP checksum handling. teraplane forwards on L3 and does NOT validate the L4 checksum. So:
#   - an IPv4 UDP datagram with checksum 0 (LEGAL - "no checksum computed") is forwarded, correctly.
#   - an IPv6 UDP datagram with checksum 0 (ILLEGAL per RFC 8200 - a host must discard it) is ALSO
#     forwarded: teraplane doesn't inspect the transport checksum, so this is a documented boundary, not
#     a validation feature. The endpoint host is the one that drops the illegal v6 datagram.
# This pins that the forwarding plane is L4-checksum-transparent on both families.
#
#   hostA ─ e154a teraplane e154b ─ hostB 10.9.0.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e154
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8:a::1/64;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
        address 2001:db8:b::1/64;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1; innns $T-a ping6 -c1 -W1 2001:db8:b::10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "control: a normal (valid-checksum) UDP datagram is forwarded"
CAP="$RUNDIR/ok.pcap"; capture $T-b eth0 "udp port 7001" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10')/UDP(sport=1,dport=7001)/Raw(b'ok'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "a valid-checksum v4 UDP reaches hostB" "$CAP" "10\.0\.0\.10\.1 > 10\.9\.0\.10\.7001"

section "IPv4 UDP with checksum 0 (legal, 'no checksum') is forwarded"
CAP2="$RUNDIR/v4z.pcap"; capture $T-b eth0 "udp port 7002" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10')/UDP(sport=1,dport=7002,chksum=0)/Raw(b'z4'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the checksum-0 v4 UDP reached hostB" "$CAP2" "10\.9\.0\.10\.7002"

section "IPv6 UDP with checksum 0 (illegal per RFC 8200) is ALSO forwarded (no L4 validation)"
CAP3="$RUNDIR/v6z.pcap"; capture $T-b eth0 "ip6 and udp port 7003" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(dst='2001:db8:b::10')/UDP(sport=1,dport=7003,chksum=0)/Raw(b'z6'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the checksum-0 v6 UDP was forwarded to hostB (boundary: teraplane doesn't validate L4)" "$CAP3" "2001:db8:a::10\.1 > 2001:db8:b::10\.7003"

section "sanity"
expect_ping "normal forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
