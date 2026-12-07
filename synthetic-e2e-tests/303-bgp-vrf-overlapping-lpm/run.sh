#!/usr/bin/env bash
# 303 - overlapping prefixes of DIFFERENT mask length in DIFFERENT VRFs must not
# contaminate each other's longest-prefix match. In a single global RIB, 172.16.0.0/16
# and 172.16.10.0/24 are two entries and LPM would prefer the /24 for 172.16.10.x. But
# here the /16 is learned only in red and the /24 only in blue -- two independent
# routing domains. red must have ONLY the /16, blue ONLY the /24, and LPM in each table
# must resolve within that table alone.
#
#   peer-red  10.0.0.10 (AS 65010, adv 172.16.0.0/16,  hosts 172.16.200.1) --e303i[red]  10.0.0.1 teraplane
#   client-red 10.0.1.10                                                    --e303j[red]  10.0.1.1
#   peer-blue 10.1.0.10 (AS 65020, adv 172.16.10.0/24, hosts 172.16.10.1)  --e303k[blue] 10.1.0.1
#   client-blue 10.1.1.10                                                   --e303l[blue] 10.1.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e303
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-pr; vlink ${T}i $T-pr eth0
innns $T-pr ip addr add 10.0.0.10/24 dev eth0
innns $T-pr ip addr add 172.16.200.1/32 dev eth0
innns $T-pr ip route add default via 10.0.0.1
nsadd $T-cr; vlink ${T}j $T-cr eth0
innns $T-cr ip addr add 10.0.1.10/24 dev eth0
innns $T-cr ip route add default via 10.0.1.1
nsadd $T-pb; vlink ${T}k $T-pb eth0
innns $T-pb ip addr add 10.1.0.10/24 dev eth0
innns $T-pb ip addr add 172.16.10.1/32 dev eth0
innns $T-pb ip route add default via 10.1.0.1
nsadd $T-cb; vlink ${T}l $T-cb eth0
innns $T-cb ip addr add 10.1.1.10/24 dev eth0
innns $T-cb ip route add default via 10.1.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;  address 10.0.0.1/24; }
    ${T}j { driver afpacket; table red;  address 10.0.1.1/24; }
    ${T}k { driver afpacket; table blue; address 10.1.0.1/24; }
    ${T}l { driver afpacket; table blue; address 10.1.1.1/24; }
}
routing {
    table main { } table red { } table blue { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; table red;  import accept-all; }
        neighbor 10.1.0.10 { peer-as 65020; table blue; import accept-all; }
    }
}
EOF

birdconf() { # <file> <routerid> <localas> <peer-gw> <prefix>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $5 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
birdconf "$RUNDIR/bird-red.conf"  10.0.0.10 65010 10.0.0.1 172.16.0.0/16
birdconf "$RUNDIR/bird-blue.conf" 10.1.0.10 65020 10.1.0.1 172.16.10.0/24

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "pr 10.0.0.1" "cr 10.0.1.1" "pb 10.1.0.1" "cb 10.1.1.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-pr bird -f -c "$RUNDIR/bird-red.conf"  -s "$RUNDIR/bird-r.ctl" >"$RUNDIR/bird-r.log" 2>&1 & _PIDS+=($!)
innns $T-pb bird -f -c "$RUNDIR/bird-blue.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
sleep 1.5

section "each table has ONLY its own prefix (no overlap contamination)"
red  | grep -qE "^172\.16\.0\.0/16[[:space:]]+bgp"   && pass "red has 172.16.0.0/16"      || { fail "red missing /16"; red|sed 's/^/  /'; }
if red  | grep -qE "^172\.16\.10\.0/24"; then fail "red LEAKED blue's /24"; else pass "red does NOT have the /24"; fi
blue | grep -qE "^172\.16\.10\.0/24[[:space:]]+bgp"  && pass "blue has 172.16.10.0/24"    || { fail "blue missing /24"; blue|sed 's/^/  /'; }
if blue | grep -qE "^172\.16\.0\.0/16"; then fail "blue LEAKED red's /16"; else pass "blue does NOT have the /16"; fi

section "DATA PLANE: LPM resolves within each table only"
# red covers 172.16.200.1 via its /16; blue's 172.16.10.1 is NOT in red at all
expect_ping   "client-red -> 172.16.200.1 (red /16)"           $T-cr 172.16.200.1
expect_noping "client-red -/-> 172.16.10.1 (blue's /24 absent in red)" $T-cr 172.16.10.1
# blue covers 172.16.10.1 via its /24; 172.16.200.1 is NOT in blue (no /16)
expect_ping   "client-blue -> 172.16.10.1 (blue /24)"          $T-cb 172.16.10.1
expect_noping "client-blue -/-> 172.16.200.1 (red's /16 absent in blue)" $T-cb 172.16.200.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
