#!/usr/bin/env bash
# 56 — the PACKET_MMAP driver (`driver afpacketmmap`), the memory-mapped ring variant of
# the afpacket backend. Everything the default afpacket driver does must work over it:
# dual-stack forwarding, ARP/ND, and a feature (an ACL) on top. This proves the backend
# is interchangeable and the graph is driver-agnostic.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e56a (ingress-acl guard) teraplane e56b ─ hostB 10.0.1.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e56
SOCK="$RUNDIR/$T.sock"

section "Topology (driver afpacketmmap on both ports)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacketmmap; address 10.0.0.1/24; address 2001:db8:a::1/64; ingress-acl guard; }
    ${T}b { driver afpacketmmap; address 10.0.1.1/24; address 2001:db8:b::1/64; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "dual-stack forwarding works over the PACKET_MMAP ring"
expect_ping  "v4: hostA -> hostB"  $T-a 10.0.1.10
expect_ping6 "v6: hostA -> hostB"  $T-a 2001:db8:b::10
expect_ping  "hostA reaches the gateway (ARP)" $T-a 10.0.0.1
expect_ping6 "hostA reaches the v6 gateway (ND)" $T-a 2001:db8:a::1

section "the driver is reported and neighbors resolve"
expect_show "show interfaces reports the afpacketmmap driver" "$SOCK" "afpacketmmap" -- show interfaces
expect_show "show neighbors has hostA (ARP)" "$SOCK" "10.0.0.10" -- show neighbors

section "a feature (ACL) still applies over this driver"
b=$(acl_hits "$SOCK" no-telnet)
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "tcp port 23" "$CAP"
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='10.0.1.10')/TCP(dport=23,flags='S'), count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
expect_acl_hit "the deny term fired over afpacketmmap" "$SOCK" no-telnet "$b"
pcap_lacks "the blocked SYN did not reach hostB" "$CAP" "> 10\.0\.1\.10\.23"

section "throughput sanity: a burst forwards and shows on the counters"
r0=$(rc "$SOCK" show interfaces 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v n=${T}b '$1==n{print $9}')
innns $T-a ping -c20 -i0.05 -q 10.0.1.10 >/dev/null 2>&1
sleep 0.3
r1=$(rc "$SOCK" show interfaces 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v n=${T}b '$1==n{print $9}')
info "e56b tx packets: $r0 -> $r1"
[ "${r1:-0}" -gt "${r0:-0}" ] && pass "the egress TX counter advanced with the burst" || fail "TX counter did not advance ($r0 -> $r1)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
