#!/usr/bin/env bash
# 133 — DSCP/ToS transparency. A forwarding plane must not silently re-mark traffic: the IPv4 ToS
# byte (and the IPv6 Traffic Class) has to survive a routed hop unchanged, so QoS markings set at
# the edge still mean something downstream. teraplane's rewrite touches only TTL + header checksum, so
# DSCP passes through. The one boundary this pins: on GRE encapsulation the OUTER header is built
# fresh with ToS 0 (inner DSCP is not copied outward), so a provider doing DSCP-based queueing on
# the underlay would not see the tenant's marking - worth knowing, and asserted here.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e133a teraplane e133b ─ hostB 10.9.0.10 / 2001:db8:b::10
#   peer 192.168.99.2 ─ e133u teraplane (gre0) ; route 10.7.0.0/24 -> gre0
source "$(dirname "$0")/../lib/common.sh"
T=e133
SOCK="$RUNDIR/$T.sock"

section "Topology (a routed dual-stack path + a GRE tunnel)"
nsadd $T-a; nsadd $T-b; nsadd $T-peer
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}u $T-peer eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
innns $T-peer ip addr add 192.168.99.2/24 dev eth0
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
    ${T}u {
        driver afpacket;
        address 192.168.99.1/24;
    }
    gre0 {
        tunnel {
            source 192.168.99.1;
            destination 192.168.99.2;
        }
    }
}
routing {
    table main {
        route 10.7.0.0/24 {
            tunnel gre0;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1; innns $T-peer ping -c1 -W1 192.168.99.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "IPv4 DSCP/ToS is preserved across a routed hop (EF, 0xb8)"
innns $T-b python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=3,count=2,filter='udp port 9001')
print('TOS ' + ' '.join('0x%02x'%p[IP].tos for p in pk if IP in p))" >"$RUNDIR/v4.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10',tos=0xb8,ttl=64)/UDP(sport=1,dport=9001)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
grep -q "0xb8" "$RUNDIR/v4.txt" && pass "the far side saw ToS 0xb8 unchanged ($(cat "$RUNDIR/v4.txt"))" || fail "IPv4 ToS not preserved ($(cat "$RUNDIR/v4.txt"))"

section "IPv6 Traffic Class is preserved across a routed hop"
innns $T-b python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=3,count=2,filter='ip6 and udp port 9002')
print('TC ' + ' '.join('0x%02x'%p[IPv6].tc for p in pk if IPv6 in p))" >"$RUNDIR/v6.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(dst='2001:db8:b::10',tc=0xb8,hlim=64)/UDP(sport=1,dport=9002)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
grep -q "0xb8" "$RUNDIR/v6.txt" && pass "the far side saw Traffic Class 0xb8 unchanged ($(cat "$RUNDIR/v6.txt"))" || fail "IPv6 TC not preserved ($(cat "$RUNDIR/v6.txt"))"

section "GRE encap: the OUTER header carries ToS 0 (inner DSCP not copied outward)"
innns $T-peer python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=3,count=2,filter='proto 47')
for p in pk:
    if IP in p and GRE in p:
        inner = p[GRE].payload
        it = inner.tos if IP in inner else -1
        print('OUTER 0x%02x INNER 0x%02x' % (p[IP].tos, it))" >"$RUNDIR/gre.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.7.0.5',tos=0xb8,ttl=64)/UDP(sport=1,dport=9003)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
info "GRE ToS: $(cat "$RUNDIR/gre.txt")"
grep -qE "OUTER 0x00" "$RUNDIR/gre.txt" && pass "the GRE outer ToS is 0 (inner marking not reflected outward)" || fail "unexpected outer ToS ($(cat "$RUNDIR/gre.txt"))"
grep -qE "INNER 0xb8" "$RUNDIR/gre.txt" && pass "the tenant's DSCP is preserved on the INNER packet" || fail "inner DSCP not preserved ($(cat "$RUNDIR/gre.txt"))"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
