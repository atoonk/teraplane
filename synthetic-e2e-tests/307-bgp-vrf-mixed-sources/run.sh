#!/usr/bin/env bash
# 307 - the same prefix from DIFFERENT source types in different VRFs. red learns
# 203.0.113.0/24 via eBGP; blue has it as a STATIC route. These must not compete
# (different tables): red installs it as bgp/20, blue as static/1, each resolved and
# forwarded in its own table. Proves competing-source selection is per-table and that
# a BGP route in one VRF and a static in another for the same prefix stay independent.
#
#   peer-red 10.0.0.10 (AS 65010, hosts 203.0.113.1) --e307i[red]  10.0.0.1 teraplane
#   client-red 10.0.1.10                              --e307j[red]  10.0.1.1
#   blue static-nh host 10.1.9.9 (hosts 203.0.113.2) --e307k[blue] 10.1.9.1
#   client-blue 10.1.1.10                             --e307l[blue] 10.1.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e307
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-pr; vlink ${T}i $T-pr eth0
innns $T-pr ip addr add 10.0.0.10/24 dev eth0
innns $T-pr ip addr add 203.0.113.1/32 dev eth0
innns $T-pr ip route add default via 10.0.0.1
nsadd $T-cr; vlink ${T}j $T-cr eth0
innns $T-cr ip addr add 10.0.1.10/24 dev eth0
innns $T-cr ip route add default via 10.0.1.1
nsadd $T-bh; vlink ${T}k $T-bh eth0     # blue's static next-hop, hosts 203.0.113.2
innns $T-bh ip addr add 10.1.9.9/24 dev eth0
innns $T-bh ip addr add 203.0.113.2/32 dev eth0
innns $T-bh ip route add default via 10.1.9.1
nsadd $T-cb; vlink ${T}l $T-cb eth0
innns $T-cb ip addr add 10.1.1.10/24 dev eth0
innns $T-cb ip route add default via 10.1.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;  address 10.0.0.1/24; }
    ${T}j { driver afpacket; table red;  address 10.0.1.1/24; }
    ${T}k { driver afpacket; table blue; address 10.1.9.1/24; }
    ${T}l { driver afpacket; table blue; address 10.1.1.1/24; }
}
routing {
    table main { } table red { }
    table blue {
        route 203.0.113.0/24 { next-hop 10.1.9.9; }
    }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; table red; import accept-all; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65010; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "pr 10.0.0.1" "cr 10.0.1.1" "bh 10.1.9.1" "cb 10.1.1.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-pr bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }
sleep 1.5

section "same prefix, different source per table (no cross-table competition)"
ok=""; for i in $(seq 1 40); do red | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "red: 203.0.113.0/24 is bgp/20" || { fail "red not bgp/20"; red|grep 203|sed 's/^/  /'; }
blue | grep -qE "^203\.0\.113\.0/24[[:space:]]+static[[:space:]]+1" | head -1 >/dev/null && \
  blue | grep -E "^203\.0\.113\.0/24[[:space:]]+static" | grep -q active && pass "blue: 203.0.113.0/24 is static/1 (active)" || { fail "blue not static/1"; blue|grep 203|sed 's/^/  /'; }
if red  | grep -qE "^203\.0\.113\.0/24[[:space:]]+static"; then fail "blue's static leaked into red"; else pass "red has no static candidate (isolated)"; fi
if blue | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp"; then fail "red's bgp route leaked into blue"; else pass "blue has no bgp candidate (isolated)"; fi

section "DATA PLANE: each table forwards via its own source"
expect_ping "client-red -> 203.0.113.1 (via eBGP peer)"        $T-cr 203.0.113.1
expect_ping "client-blue -> 203.0.113.2 (via static next-hop)" $T-cb 203.0.113.2

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
