#!/usr/bin/env bash
# 165 — a tunnel-encapsulation loop is bounded, not infinite. If a GRE tunnel's own destination is
# reachable only THROUGH that tunnel, a packet routed into it gets encapsulated, the outer packet is
# routed back into the same tunnel, encapsulated again, and so on. Two independent guards stop this:
# each encap consumes packet headroom until ErrEncapNoRoom fires (a fixed 64-byte headroom, ~18 B
# reserved), and each encap also decrements the inner TTL. So the packet is dropped after a few
# wraps - never looping forever and never crashing - while ordinary forwarding is unaffected.
#
#   hostA 10.0.0.10 ─ e165a teraplane e165b ─ hostB 10.9.0.10 (normal path)
#   gre0 src 192.168.0.1 dst 192.168.0.2 ; route 192.168.0.2/32 -> gre0 (the underlay loops into the tunnel)
source "$(dirname "$0")/../lib/common.sh"
T=e165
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
    ${T}u { driver afpacket; address 192.168.0.1/24; }
    gre0 {
        tunnel {
            source 192.168.0.1;
            destination 192.168.0.2;
        }
    }
}
routing {
    table main {
        route 10.20.0.0/24 {
            tunnel gre0;
        }
        route 192.168.0.2/32 {
            tunnel gre0;
        }
    }
}
EOF
ip link del ${T}u 2>/dev/null; ip link add ${T}u type veth peer name ${T}up 2>/dev/null
ip link set ${T}u up; ip link set ${T}up up; _LINK+=(${T}u)
ethtool -K ${T}u tx off rx off >/dev/null 2>&1
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
pass "teraplane accepted the self-referential tunnel config and booted"
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "a packet into the looping tunnel is dropped (bounded), not looped forever"
d0=$(drops)
IMAC=$(cat /sys/class/net/${T}a/address)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.5',ttl=64)/UDP(sport=1,dport=9)/Raw(b'x'*100), iface='eth0', count=5, verbose=0)" 2>/dev/null
sleep 0.5
[ "$(drops)" -gt "$d0" ] && pass "the encapsulation loop was bounded and the packet dropped (counted)" || fail "no drop recorded for the encap loop"
info "drop reasons: $(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{printf "%s=%s ",$2,$3}')"

section "the daemon is healthy and normal forwarding is unaffected"
expect_ping "hostA -> hostB (a normal path) still works" $T-a 10.9.0.10
expect_show "the API is still responsive" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (the encap loop crashed the daemon)"; else pass "panics counter is zero (loop bounded safely)"; fi
finish
