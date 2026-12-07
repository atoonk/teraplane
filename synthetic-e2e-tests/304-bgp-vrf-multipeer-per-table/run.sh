#!/usr/bin/env bash
# 304 - the trickiest case: a table has MULTIPLE peers for the same prefix, AND
# another table also has it. This is where the fix's correctness rests on gobgp's
# per-destination path order being usable per-table. red has two eBGP peers R1 and R2
# both advertising 203.0.113.0/24 (R2 prepends, so R1 is the better red path); blue
# has one peer B. teraplane must install red via R1 (red's own best, NOT R2, NOT B) and
# blue via B -- proving within-table best-path AND cross-table isolation hold together.
#
#   R1 10.0.0.10 (AS 65010, AS-path len 1, hosts 203.0.113.1) --e304i[red]  10.0.0.1 teraplane
#   R2 10.0.3.10 (AS 65030, AS-path len 3)                    --e304m[red]  10.0.3.1
#   client-red 10.0.1.10                                      --e304j[red]  10.0.1.1
#   B  10.1.0.10 (AS 65020, hosts 203.0.113.2)                --e304k[blue] 10.1.0.1
#   client-blue 10.1.1.10                                     --e304l[blue] 10.1.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e304
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-r1; vlink ${T}i $T-r1 eth0
innns $T-r1 ip addr add 10.0.0.10/24 dev eth0
innns $T-r1 ip addr add 203.0.113.1/32 dev eth0
innns $T-r1 ip route add default via 10.0.0.1
nsadd $T-r2; vlink ${T}m $T-r2 eth0
innns $T-r2 ip addr add 10.0.3.10/24 dev eth0
innns $T-r2 ip route add default via 10.0.3.1
nsadd $T-cr; vlink ${T}j $T-cr eth0
innns $T-cr ip addr add 10.0.1.10/24 dev eth0
innns $T-cr ip route add default via 10.0.1.1
nsadd $T-b; vlink ${T}k $T-b eth0
innns $T-b ip addr add 10.1.0.10/24 dev eth0
innns $T-b ip addr add 203.0.113.2/32 dev eth0
innns $T-b ip route add default via 10.1.0.1
nsadd $T-cb; vlink ${T}l $T-cb eth0
innns $T-cb ip addr add 10.1.1.10/24 dev eth0
innns $T-cb ip route add default via 10.1.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;  address 10.0.0.1/24; }
    ${T}m { driver afpacket; table red;  address 10.0.3.1/24; }
    ${T}j { driver afpacket; table red;  address 10.0.1.1/24; }
    ${T}k { driver afpacket; table blue; address 10.1.0.1/24; }
    ${T}l { driver afpacket; table blue; address 10.1.1.1/24; }
}
routing {
    table main { } table red { } table blue { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; table red;  import accept-all; }  # R1 (best red)
        neighbor 10.0.3.10 { peer-as 65030; table red;  import accept-all; }  # R2 (worse red)
        neighbor 10.1.0.10 { peer-as 65020; table blue; import accept-all; }  # B
    }
}
EOF

# R1: plain (AS-path len 1). R2: prepend twice (len 3). B: plain.
plain() { cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
plain "$RUNDIR/bird-r1.conf" 10.0.0.10 65010 10.0.0.1
plain "$RUNDIR/bird-b.conf"  10.1.0.10 65020 10.1.0.1
cat >"$RUNDIR/bird-r2.conf" <<EOF
router id 10.0.3.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65030; neighbor 10.0.3.1 as 65001; ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65030); bgp_path.prepend(65030); accept; } reject; }; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "r1 10.0.0.1" "r2 10.0.3.1" "cr 10.0.1.1" "b 10.1.0.1" "cb 10.1.1.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-r1 bird -f -c "$RUNDIR/bird-r1.conf" -s "$RUNDIR/bird-r1.ctl" >"$RUNDIR/bird-r1.log" 2>&1 & _PIDS+=($!)
innns $T-r2 bird -f -c "$RUNDIR/bird-r2.conf" -s "$RUNDIR/bird-r2.ctl" >"$RUNDIR/bird-r2.log" 2>&1 & _PIDS+=($!)
innns $T-b  bird -f -c "$RUNDIR/bird-b.conf"  -s "$RUNDIR/bird-b.ctl"  >"$RUNDIR/bird-b.log"  2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "all three sessions establish"
for i in $(seq 1 70); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && pass "3 sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }
sleep 1.5

section "red installs its OWN best (R1), not R2, not B; exactly once"
red | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.0\.0\.10" && pass "red via R1 (10.0.0.10, shorter AS-path)" || { fail "red not via R1"; red|grep 203|sed 's/^/  /'; }
n=$(red | grep -cE "^203\.0\.113\.0/24[[:space:]]"); [ "$n" = "1" ] && pass "red has exactly one copy" || { fail "red has $n"; red|grep 203|sed 's/^/  /'; }

section "blue installs B independently (its own peer)"
blue | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.1\.0\.10" && pass "blue via B (10.1.0.10)" || { fail "blue not via B"; blue|grep 203|sed 's/^/  /'; }

section "DATA PLANE: red forwards via R1 (hosts .1), blue via B (hosts .2)"
expect_ping   "client-red -> 203.0.113.1 (R1 hosts it)"  $T-cr 203.0.113.1
expect_noping "client-red -/-> 203.0.113.2 (only behind B/blue)" $T-cr 203.0.113.2
expect_ping   "client-blue -> 203.0.113.2 (B hosts it)"  $T-cb 203.0.113.2

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
