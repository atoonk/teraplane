#!/usr/bin/env bash
# 347 - break it: the two control planes at once. Interface A runs the Linux
# Control Plane (BIRD on a TAP); interface B runs the EMBEDDED BGP speaker (gobgp
# on the host stack). The per-interface punt split must send A's control traffic
# to the TAP and B's to the host stack, both learn routes into the one RIB under
# their own sources, and the dataplane forwards using both.
#
#   peerA (BIRD, AS 65010, 203.0.113.0/24) --e347a[linux-cp+BIRD-on-tap]  Teraplane
#   peerB (BIRD, AS 65020, 198.51.100.0/24) --e347b[embedded bgp, host stack]
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
T=e347
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology: one linux-cp interface + one embedded-BGP interface"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0
innns $T-a ip addr add 203.0.113.5/32 dev eth0; innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.0.1.2/24 dev eth0
innns $T-b ip addr add 198.51.100.5/32 dev eth0; innns $T-b ip route add default via 10.0.1.1
ip link set ${T}a arp off 2>/dev/null; sysctl -qw net.ipv4.conf.${T}a.rp_filter=1 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.1.1;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.1.2 { peer-as 65020; import any; export any; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done

section "daemons: BIRD-on-TAP for A (LCP), BIRD peers for both sides"
cat >"$RUNDIR/bird-us.conf" <<EOF
router id 10.0.0.1;
protocol device { }
protocol direct { ipv4; interface "$TAPA"; }
protocol kernel { ipv4 { import none; export where source != RTS_DEVICE; }; }
protocol bgp pa { local as 65001; neighbor 10.0.0.2 as 65010; ipv4 { import all; export all; }; }
EOF
bird -f -c "$RUNDIR/bird-us.conf" -s "$RUNDIR/bird-us.ctl" >"$RUNDIR/bird-us.log" 2>&1 & _PIDS+=($!)
peer() { # <ns> <rid> <as> <us> <prefix>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $5 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}
peer a 10.0.0.2 65010 10.0.0.1 203.0.113.0/24
peer b 10.0.1.2 65020 10.0.1.1 198.51.100.0/24

section "both control planes converge simultaneously"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 80); do rib | grep -qE "^203\.0\.113\.0/24 .*lcp" && rib | grep -qE "^198\.51\.100\.0/24 .*bgp" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "LCP route (source lcp) and embedded-BGP route (source bgp) coexist in one RIB" || { fail "sources wrong or missing"; rib|sed 's/^/  /'; }
rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "10\.0\.1\.2.*ESTABLISHED" && pass "embedded speaker ESTABLISHED on iface B (host stack punt intact)" || fail "embedded BGP not up"
birdc -s "$RUNDIR/bird-us.ctl" show protocols 2>/dev/null | grep -qE "pa .*Established" && pass "BIRD-on-TAP Established on iface A (LCP punt intact)" || fail "LCP BGP not up"

section "the dataplane forwards using routes from BOTH control planes"
o=$(innns $T-b ping -c3 -W2 203.0.113.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "embedded-BGP side reached the LCP-learned prefix" || fail "B->A forwarding failed"
o=$(innns $T-a ping -c3 -W2 198.51.100.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "LCP side reached the embedded-BGP-learned prefix" || fail "A->B forwarding failed"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
