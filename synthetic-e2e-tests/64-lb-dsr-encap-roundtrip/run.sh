#!/usr/bin/env bash
# 64 — DSR-encap (IP-in-IP) load balancing, END TO END across subnets. The balancer wraps
# the client->VIP packet in an outer IPIP header to the backend (which can live on a
# different subnet); the backend decapsulates (kernel tunl0), sees the inner VIP on its
# loopback, serves the request, and replies DIRECTLY to the client (DSR — the balancer is
# off the return path). Scenario 23 checked the encap shape on the wire; this drives a
# full HTTP round trip through a real kernel IPIP decapsulator.
#
#   client 10.0.9.10 ─ e64c teraplane e64b ─ backend 10.0.8.11 (tunl0 decap, VIP on lo)
#   VIP 10.0.8.100:80 dsr-encap, outer source 10.0.8.1
source "$(dirname "$0")/../lib/common.sh"
T=e64
SOCK="$RUNDIR/$T.sock"
VIP=10.0.8.100

section "Topology (routed client + one IPIP-decap backend)"
nsadd $T-cli; nsadd $T-be
vlink ${T}c $T-cli eth0; vlink ${T}b $T-be eth0
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
innns $T-be ip addr add 10.0.8.11/24 dev eth0; innns $T-be ip route add default via 10.0.8.1
# backend decapsulates IPIP with the kernel's fallback tunnel, owns the VIP on lo
innns $T-be modprobe ipip 2>/dev/null || modprobe ipip 2>/dev/null
innns $T-be ip link set tunl0 up 2>/dev/null
innns $T-be sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null
innns $T-be sysctl -qw net.ipv4.conf.tunl0.rp_filter=0 2>/dev/null
innns $T-be ip addr add $VIP/32 dev lo

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
}
routing { table main { } }
loadbalancer {
    vip enc { address $VIP; protocol tcp; port 80; mode dsr-encap; encap { source 10.0.8.1; } backend 10.0.8.11; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-be $VIP 80 "backend-dsr"
innns $T-be ping -c1 -W1 10.0.8.1 >/dev/null 2>&1   # warm teraplane's ARP to the backend

section "the balancer IP-in-IP encapsulates the client->VIP packet to the backend"
CAP="$RUNDIR/enc.pcap"; capture $T-be eth0 "ip proto 4" "$CAP"
innns $T-cli python3 -c "from scapy.all import *; send(IP(dst='$VIP')/TCP(sport=41000,dport=80,flags='S'), count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the backend receives an IPIP (proto-4) packet from the balancer source" "$CAP" "10\.0\.8\.1 > 10\.0\.8\.11"

section "a full HTTP round trip completes through the kernel IPIP decapsulator (DSR)"
OUT=$(innns $T-cli curl -s -m4 "http://$VIP/" 2>/dev/null)
info "client got: '$OUT'"
[ "$OUT" = "backend-dsr" ] && pass "client -> VIP:80 served by the backend over DSR-encap" || fail "no DSR-encap round trip (got '$OUT')"

section "the reply comes DIRECTLY from the backend as the VIP (balancer off the return path)"
CAP2="$RUNDIR/ret.pcap"; capture $T-cli eth0 "tcp and src host $VIP" "$CAP2"
innns $T-cli curl -s -m4 "http://$VIP/" >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the client sees return traffic sourced from the VIP" "$CAP2" "$VIP\.80 >"

section "show"
expect_show "show loadbalancer lists the dsr-encap VIP" "$SOCK" "enc|$VIP" -- show loadbalancer
expect_show "the backend shows served packets"          "$SOCK" "10.0.8.11" -- show loadbalancer
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
