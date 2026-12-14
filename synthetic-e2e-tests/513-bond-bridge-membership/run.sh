#!/usr/bin/env bash
# 513 - bond membership and bridging, changed live.
#
# A bond that is a bridge port has its members' frames switched as the
# bond's. Three changes of membership, each one commit:
#   - a member leaves the bridged bond: its frames are no longer switched;
#   - a plain port joins the bridged bond: its frames are switched;
#   - a member of an LACP bond that LACP holds blocked (no partner on it)
#     leaves that bond and becomes a routed port with an address of its
#     own, rejoins, then leaves again to become a bridge port: each time it
#     forwards. The bond has a VLAN subinterface, which shares the bond's
#     state and must not pass for another bond that still has the port.
#
#   a0 10.0.5.10 -- m0 \
#   a1 10.0.5.11 -- m1  } bond0 (static) --+
#   a2 10.0.5.13 -- m2 (plain at first)    +-- bridge-domain lan -- acc -- b 10.0.5.20
#   c  10.0.5.12 -- l1 \                   |
#   kernel 802.3ad - l2 } lz (LACP, routed 10.1.4.1, vlan 100 10.1.40.1;
#                           l1 hears no partner)
#
# Each member has a host of its own, so what the lab watches is one way: a
# broadcast from that host, seen or not seen on b's wire. (A reply towards a
# bond leaves on whichever member the flow hashes to.)
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e513
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology"
for n in a0 a1 a2 b c k; do nsadd $T-$n; done
mlink ${T}m0 $T-a0 eth0; innns $T-a0 ip addr add 10.0.5.10/24 dev eth0
mlink ${T}m1 $T-a1 eth0; innns $T-a1 ip addr add 10.0.5.11/24 dev eth0
mlink ${T}m2 $T-a2 eth0; innns $T-a2 ip addr add 10.0.5.13/24 dev eth0
mlink ${T}l1 $T-c eth0;  innns $T-c ip addr add 10.0.5.12/24 dev eth0
mlink ${T}acc $T-b eth0; innns $T-b ip addr add 10.0.5.20/24 dev eth0
mlink ${T}l2 $T-k l2
kbond $T-k klz 10.1.4.10/24 "lacp_rate fast" l2
mkconf() { cat <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    ${T}m2 { driver afpacket; }
    ${T}l1 { driver afpacket; $3 }
    ${T}l2 { driver afpacket; }
    ${T}acc { driver afpacket; bridge-domain lan; }
    bond0 { bond { $1 } bridge-domain lan; }
    lz { bond { $2 lacp active; } address 10.1.4.1/24; vlan 100 { address 10.1.40.1/24; } }
}
bridge-domains {
    lan { }
}
routing {
    table main {
    }
}
CONF
}
mkconf "member ${T}m0; member ${T}m1;" "member ${T}l1; member ${T}l2;" "" >"$RUNDIR/teraplane.conf"
mkconf "member ${T}m0; member ${T}m2;" "member ${T}l1; member ${T}l2;" "" >"$RUNDIR/swap.conf"
mkconf "member ${T}m0; member ${T}m1;" "member ${T}l1; member ${T}l2;" "" >"$RUNDIR/back.conf"
mkconf "member ${T}m0; member ${T}m1;" "member ${T}l2;" "address 10.0.5.1/24;" >"$RUNDIR/l1routed.conf"
# Its own file: a commit rewrites the file the router started from.
mkconf "member ${T}m0; member ${T}m1;" "member ${T}l1; member ${T}l2;" "" >"$RUNDIR/rejoin.conf"
mkconf "member ${T}m0; member ${T}m1;" "member ${T}l2;" "bridge-domain lan;" >"$RUNDIR/l1bridge.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# enters <host> <address> : an ARP request from that host is seen on b's wire.
enters() {
	local out="$RUNDIR/cap.$1" p
	ip -n $T-$1 neigh flush dev eth0 2>/dev/null
	innns $T-b timeout 3 tcpdump -ln -i eth0 --immediate-mode -c1 "arp src host $2" >"$out" 2>/dev/null & p=$!
	sleep 0.5
	innns $T-$1 ping -c2 -i0.3 -W1 10.0.5.20 >/dev/null 2>&1
	wait $p 2>/dev/null
	grep -q "$2" "$out"
}

section "before: both members of the bridged bond are switched; the others are not"
expect_eventually "a0 (member m0) is switched to b" 10 enters a0 10.0.5.10
expect_eventually "a1 (member m1) is switched to b" 10 enters a1 10.0.5.11
expect_fail "a2 (a plain port) is not" enters a2 10.0.5.13
expect_eventually "lz has ${T}l2 distributing" 20 lacp_is "$SOCK" lz ${T}l2 state distributing
expect_fail "c (an LACP member with no partner) is not" enters c 10.0.5.12
[ "$(lacp_field "$SOCK" lz ${T}l1 state)" != distributing ] && pass "lz holds ${T}l1 blocked: $(lacp_field "$SOCK" lz ${T}l1 state)" || fail "${T}l1 distributes with no partner"

section "one commit: m1 leaves the bridged bond and m2 joins it"
rc "$SOCK" config load "$RUNDIR/swap.conf" >/dev/null 2>&1
expect_ok "commit" rc "$SOCK" commit
expect_eventually "a2 (the member it gained) is switched to b" 10 enters a2 10.0.5.13
expect_eventually "a0 (the member it kept) is switched to b" 10 enters a0 10.0.5.10
expect_fail "a1 (the member that left) is no longer switched" enters a1 10.0.5.11

section "and back"
rc "$SOCK" config load "$RUNDIR/back.conf" >/dev/null 2>&1
expect_ok "commit" rc "$SOCK" commit
expect_eventually "a1 is switched again" 10 enters a1 10.0.5.11
expect_eventually "a0 still is" 10 enters a0 10.0.5.10
expect_fail "a2 no longer is" enters a2 10.0.5.13

section "one commit: the blocked LACP member leaves its bond and is routed, with an address"
rc "$SOCK" config load "$RUNDIR/l1routed.conf" >/dev/null 2>&1
expect_ok "commit" rc "$SOCK" commit
c_routed() { ip -n $T-c neigh flush dev eth0 2>/dev/null; innns $T-c ping -c1 -W1 10.0.5.1 >/dev/null 2>&1; }
expect_eventually "c (on ${T}l1) pings the port's own address 10.0.5.1" 10 c_routed
expect_eventually "lz carries on over ${T}l2" 20 innns $T-k ping -c1 -W1 10.1.4.1

section "it rejoins lz, blocked again"
rc "$SOCK" config load "$RUNDIR/rejoin.conf" >/dev/null 2>&1
expect_ok "commit" rc "$SOCK" commit
l1_back() { local st; st=$(lacp_field "$SOCK" lz ${T}l1 state); [ -n "$st" ] && [ "$st" != distributing ]; }
expect_eventually "lz lists ${T}l1 again, not distributing" 10 l1_back
info "${T}l1 in lz: $(lacp_field "$SOCK" lz ${T}l1 state)"
expect_fail "c is not switched to b" enters c 10.0.5.12

section "one commit: the blocked LACP member leaves its bond for the bridge"
rc "$SOCK" config load "$RUNDIR/l1bridge.conf" >/dev/null 2>&1
expect_ok "commit" rc "$SOCK" commit
expect_eventually "c reaches b through the bridge, both ways" 10 _ping $T-c "" 10.0.5.20
expect_ping "b reaches c" $T-b 10.0.5.12
expect_eventually "lz carries on over ${T}l2" 20 innns $T-k ping -c1 -W1 10.1.4.1
[ "$(lacp_field "$SOCK" lz ${T}l1 state)" = "" ] && pass "lz no longer lists ${T}l1" || fail "lz still lists ${T}l1"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
