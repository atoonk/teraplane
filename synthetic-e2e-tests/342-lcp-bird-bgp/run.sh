#!/usr/bin/env bash
# 342 - the flagship: an unmodified routing daemon (BIRD) runs BGP on Teraplane via
# the Linux Control Plane, and Teraplane forwards based on what BIRD learns. Our
# router (AS 65000) runs BIRD on its two linux-cp TAPs and peers eBGP with two
# neighbors; the routes BIRD learns are carried into Teraplane's FIB by the netlink
# listener, so a host behind one peer reaches a host behind the other THROUGH
# Teraplane. This is roadmap #3: FRR/BIRD-grade routing on a userspace dataplane.
#
#   pA 10.0.0.2 (AS 65010, 203.0.113.0/24) --e342a[linux-cp]  Teraplane AS 65000  e342b[linux-cp]-- pB 10.0.1.2 (AS 65020, 198.51.100.0/24)
#                                                    (BIRD on lcp-e342a + lcp-e342b, root ns)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e342
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"; TAPB="lcp-${T}b"

section "Topology: two BGP peers, one linux-cp interface each"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0
innns $T-a ip addr add 203.0.113.5/32 dev eth0; innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.0.1.2/24 dev eth0
innns $T-b ip addr add 198.51.100.5/32 dev eth0; innns $T-b ip route add default via 10.0.1.1
# Lab: keep the root-ns kernel from co-processing the afpacket-owned dataplane veths
# (a real NIC with AF_XDP steals the packet; afpacket lets the kernel see a copy).
for d in ${T}a ${T}b; do ip link set $d arp off 2>/dev/null; sysctl -qw net.ipv4.conf.$d.rp_filter=1 2>/dev/null; done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; linux-cp on; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 && break; sleep 0.1; done

section "our router runs BIRD on its TAPs (root ns) and peers eBGP with both"
cat >"$RUNDIR/bird-us.conf" <<EOF
router id 10.0.0.1;
protocol device { }
protocol direct { ipv4; interface "$TAPA", "$TAPB"; }
protocol kernel { ipv4 { import none; export filter { if source = RTS_DEVICE then reject; accept; }; }; }
protocol bgp pa { local as 65000; neighbor 10.0.0.2 as 65010; ipv4 { import all; export all; }; }
protocol bgp pb { local as 65000; neighbor 10.0.1.2 as 65020; ipv4 { import all; export all; }; }
EOF
bird -f -c "$RUNDIR/bird-us.conf" -s "$RUNDIR/bird-us.ctl" >"$RUNDIR/bird-us.log" 2>&1 & _PIDS+=($!)

peer() { # <ns> <rid> <local-as> <teraplane-ip> <prefix>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $5 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65000; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}
peer a 10.0.0.2 65010 10.0.0.1 203.0.113.0/24
peer b 10.0.1.2 65020 10.0.1.1 198.51.100.0/24

bgpup() { birdc -s "$RUNDIR/bird-us.ctl" show protocols 2>/dev/null | grep -cE "Established"; }
for i in $(seq 1 80); do [ "$(bgpup)" -ge 2 ] && break; sleep 0.5; done
[ "$(bgpup)" -ge 2 ] && pass "both eBGP sessions Established (BIRD peering over the Linux Control Plane)" || { fail "BGP not up"; birdc -s "$RUNDIR/bird-us.ctl" show protocols 2>/dev/null|sed 's/^/  /'; finish; exit 1; }

section "the routes BIRD learned are imported into Teraplane's FIB via netlink"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 60); do rib | grep -qE "^203\.0\.113\.0/24" && rib | grep -qE "^198\.51\.100\.0/24" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "both BGP-learned routes are in Teraplane's RIB (source lcp)" || { fail "routes not imported"; rib|sed 's/^/  /'; }
rib | grep -E "^203\.0\.113\.0/24" | grep -qE "10\.0\.0\.2.*lcp|lcp.*10\.0\.0\.2" && pass "203.0.113.0/24 via 10.0.0.2 (from peer A)" || fail "203 route wrong"
rib | grep -E "^198\.51\.100\.0/24" | grep -qE "10\.0\.1\.2.*lcp|lcp.*10\.0\.1\.2" && pass "198.51.100.0/24 via 10.0.1.2 (from peer B)" || fail "198 route wrong"

section "Teraplane forwards transit between the two peers over the learned routes"
innns $T-a ping -c 3 -W 2 198.51.100.5 >"$RUNDIR/ab.out" 2>&1
if grep -qE " 0% packet loss| [123] received" "$RUNDIR/ab.out"; then pass "peer A reached peer B's prefix (198.51.100.5) through Teraplane"; else fail "A->B forwarding failed"; sed 's/^/  /' "$RUNDIR/ab.out"; fi
innns $T-b ping -c 3 -W 2 203.0.113.5 >"$RUNDIR/ba.out" 2>&1
if grep -qE " 0% packet loss| [123] received" "$RUNDIR/ba.out"; then pass "peer B reached peer A's prefix (203.0.113.5) through Teraplane"; else fail "B->A forwarding failed"; sed 's/^/  /' "$RUNDIR/ba.out"; fi

section "a withdrawal propagates: drop peer A's session, its route clears"
innns $T-a birdc -s "$RUNDIR/bird-a.ctl" disable teraplane >/dev/null 2>&1
gone=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24" || { gone=1; break; }; sleep 0.5; done
[ -n "$gone" ] && pass "203.0.113.0/24 withdrawn from Teraplane after the session dropped" || { fail "route lingered"; rib|grep -E '203\.0\.113'|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
