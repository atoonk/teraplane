#!/usr/bin/env bash
# 309 - re-advertising a LEARNED route to a peer on a DIFFERENT subnet, with the
# correct next-hop. teraplane learns 203.0.113.0/24 from P1 (on 10.0.0.0/24) and, with
# export accept-all, re-advertises it to P2 (on 10.0.1.0/24). The next-hop teraplane
# sends to P2 MUST be the router's address on P2's own link (10.0.1.1), not the
# P1-side address (10.0.0.1) -- otherwise P2 cannot resolve the next-hop and drops
# the route. This is the regression test for the next-hop-self source-address bug:
# before the fix, teraplane sourced every session from the first listen (10.0.0.1) and
# advertised that as next-hop, so P2 received nothing.
#
#   P1 10.0.0.10 (AS 65011, announces 203.0.113.0/24, hosts 203.0.113.1) --e309i 10.0.0.1  teraplane
#   P2 10.0.1.10 (AS 65012, receives + forwards)                         --e309j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e309
SOCK="$RUNDIR/$T.sock"

section "Topology: two eBGP peers on different subnets"
nsadd $T-1; vlink ${T}i $T-1 eth0
innns $T-1 ip addr add 10.0.0.10/24 dev eth0
innns $T-1 ip addr add 203.0.113.1/32 dev eth0
innns $T-1 ip route add default via 10.0.0.1
nsadd $T-2; vlink ${T}j $T-2 eth0
innns $T-2 ip addr add 10.0.1.10/24 dev eth0
innns $T-2 ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; export accept-all; }
    }
}
EOF

# P1 originates the prefix.
cat >"$RUNDIR/b1.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
# P2 receives from teraplane and installs into its kernel FIB so it can forward.
cat >"$RUNDIR/b2.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-2 ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-1 bird -f -c "$RUNDIR/b1.conf" -s "$RUNDIR/b1.ctl" >"$RUNDIR/b1.log" 2>&1 & _PIDS+=($!)
innns $T-2 bird -f -c "$RUNDIR/b2.conf" -s "$RUNDIR/b2.ctl" >"$RUNDIR/b2.log" 2>&1 & _PIDS+=($!)
B2() { innns $T-2 birdc -s "$RUNDIR/b2.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish + teraplane learns the prefix from P1"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "teraplane learned 203.0.113.0/24 from P1" || { fail "not learned"; rib|grep 203|sed 's/^/  /'; }

section "P2 receives the re-advertised route with the CORRECT next-hop (10.0.1.1)"
recv=""; for i in $(seq 1 40); do recv="$(B2 show route 203.0.113.0/24 2>/dev/null)"; echo "$recv" | grep -qE "203\.0\.113\.0/24" && break; sleep 0.25; done
echo "$recv" | grep -qE "203\.0\.113\.0/24" && pass "P2 received 203.0.113.0/24 (learned route WAS re-advertised)" || { fail "P2 did not receive the route"; echo "$recv"|sed 's/^/  B2: /'; }
echo "$recv" | grep -qE "via 10\.0\.1\.1" && pass "next-hop is 10.0.1.1 (router's address on P2's link)" || { fail "wrong next-hop"; echo "$recv"|sed 's/^/  B2: /'; }
if echo "$recv" | grep -qE "via 10\.0\.0\.1"; then fail "next-hop is 10.0.0.1 (the P1-side address -- the bug)"; else pass "next-hop is NOT the P1-side 10.0.0.1"; fi
B2 show protocols all teraplane 2>/dev/null | grep -qE "Routes:[[:space:]]+1 imported" && pass "P2 imported the route (usable, next-hop resolvable)" || fail "P2 did not import it"

section "DATA PLANE: P2 forwards to the prefix through teraplane (transit)"
expect_ping "P2 -> 203.0.113.1 (transit via teraplane to P1)" $T-2 203.0.113.1

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
