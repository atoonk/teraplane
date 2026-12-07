#!/usr/bin/env bash
# 343 - OSPF over the Linux Control Plane. Our router runs a routing daemon (BIRD)
# doing OSPFv2 on a linux-cp TAP, forms an adjacency with an OSPF peer, and the
# intra-area route it learns is carried into Teraplane's FIB via netlink; Teraplane
# forwards to it. This exercises the MULTICAST punt (OSPF hellos to 224.0.0.5) on
# top of the unicast/ARP punt. (The daemon is BIRD here because FRR's path-security
# check refuses to run when the container's root fs is owned by a non-root uid; FRR
# uses the identical kernel netlink/multicast path -- see 344.)
#
#   OSPF peer 10.0.0.2 (announces 203.0.113.0/24) --e343a[linux-cp]-- Teraplane --e343b-- host 10.0.1.2
#                                                    (BIRD ospf on lcp-e343a, root ns)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
T=e343
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology: an OSPF peer on a linux-cp interface + a host on a plain one"
nsadd $T-p; vlink ${T}a $T-p eth0; innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 203.0.113.5/32 dev eth0; innns $T-p ip route add 10.0.1.0/24 via 10.0.0.1
nsadd $T-h; vlink ${T}b $T-h eth0; innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
ip link set ${T}a arp off 2>/dev/null; sysctl -qw net.ipv4.conf.${T}a.rp_filter=1 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done

section "the OSPF peer (BIRD) announces 203.0.113.0/24"
cat >"$RUNDIR/bird-p.conf" <<EOF
router id 10.0.0.2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol ospf v2 ospf4 { ipv4 { import all; export where source = RTS_STATIC; }; area 0 { interface "eth0" { type broadcast; hello 2; dead 8; }; }; }
EOF
innns $T-p bird -f -c "$RUNDIR/bird-p.conf" -s "$RUNDIR/bird-p.ctl" >"$RUNDIR/bird-p.log" 2>&1 & _PIDS+=($!)

section "our router runs BIRD OSPF on the linux-cp TAP (root ns)"
cat >"$RUNDIR/bird-us.conf" <<EOF
router id 10.0.0.1;
protocol device { }
protocol direct { ipv4; interface "$TAPA"; }
protocol kernel { ipv4 { import none; export filter { if source = RTS_DEVICE then reject; accept; }; }; }
protocol ospf v2 ospf4 { ipv4 { import all; export none; }; area 0 { interface "$TAPA" { type broadcast; hello 2; dead 8; }; }; }
EOF
bird -f -c "$RUNDIR/bird-us.conf" -s "$RUNDIR/bird-us.ctl" >"$RUNDIR/bird-us.log" 2>&1 & _PIDS+=($!)

section "the OSPF adjacency forms and the route is learned (proto ospf/bird in the kernel FIB)"
ok=""; for i in $(seq 1 60); do ip route show 203.0.113.0/24 2>/dev/null | grep -qE "proto (ospf|bird)" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "OSPF adjacency up, 203.0.113.0/24 learned via OSPF (multicast hellos punted through the TAP)" || { fail "OSPF route not learned"; ip route show 203.0.113.0/24|sed 's/^/  /'; birdc -s "$RUNDIR/bird-us.ctl" show ospf neighbors 2>/dev/null|sed 's/^/  /'; finish; exit 1; }

section "the OSPF route is imported into Teraplane's RIB and forwards"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 imported into Teraplane (source lcp)" || { fail "route not imported"; rib|sed 's/^/  /'; }
rib | grep -E "^203\.0\.113\.0/24" | grep -qE "10\.0\.0\.2" && pass "next-hop 10.0.0.2 (the OSPF peer) carried through" || fail "next-hop wrong"
innns $T-h ping -c 3 -W 2 203.0.113.5 >"$RUNDIR/fwd.out" 2>&1
if grep -qE " 0% packet loss| [123] received" "$RUNDIR/fwd.out"; then pass "the host reached 203.0.113.5 through Teraplane over the OSPF-learned route"; else fail "forwarding failed"; sed 's/^/  /' "$RUNDIR/fwd.out"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
