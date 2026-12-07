#!/usr/bin/env bash
# 166 — a GRE tunnel whose far endpoint is unreachable fails safely. The tunnel is configured and the
# route into it exists, but nothing answers ARP for the tunnel's destination address on the underlay.
# A packet routed into the tunnel is encapsulated and then dropped when the outer packet can't resolve
# its underlay next-hop (arp-pending) - the tunnel is effectively down. No crash, no wedge, and the
# rest of the router keeps forwarding. This is the tunnel analogue of an unresolved next-hop (120).
#
#   hostA 10.0.0.10 ─ e166a teraplane e166b ─ hostB 10.9.0.10 (normal path)
#   e166u underlay 192.168.0.1/24 -> (no peer answers 192.168.0.2) ; gre0 dst 192.168.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e166
SOCK="$RUNDIR/$T.sock"
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

section "Topology (the GRE underlay has no peer for the tunnel destination)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
# underlay veth with a DANGLING peer end (no IP, nobody owns 192.168.0.2)
ip link add ${T}u type veth peer name ${T}up 2>/dev/null; _LINK+=(${T}u)
ip link set ${T}u up; ip link set ${T}up up
ethtool -K ${T}u tx off rx off >/dev/null 2>&1; ethtool -K ${T}up tx off rx off >/dev/null 2>&1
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
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
pass "teraplane booted with a tunnel whose destination is unreachable"
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "traffic into the tunnel drops safely (the underlay next-hop never resolves)"
d0=$(drops)
expect_noping "hostA cannot reach 10.20.0.5 across the dead tunnel" $T-a 10.20.0.5
[ "$(drops)" -gt "$d0" ] && pass "the tunnel traffic was dropped (counted), not looped or crashed" || fail "no drop recorded"
info "drop reasons: $(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{printf "%s=%s ",$2,$3}')"

section "the rest of the router is unaffected"
expect_ping "hostA -> hostB (a normal path) still works" $T-a 10.9.0.10
expect_show "the tunnel is present in show tunnels"      "$SOCK" "gre0" -- show tunnels
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
