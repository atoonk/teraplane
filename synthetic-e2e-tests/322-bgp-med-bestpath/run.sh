#!/usr/bin/env bash
# 322 - MED tie-break in best-path. Two eBGP peers in the SAME neighbouring AS
# (65011) advertise the same prefix with different MED; with local-pref, AS-path, and
# origin all equal, the lower MED wins (MED is compared only between paths from the
# same neighbour AS). teraplane must install the lower-MED path and forward via it.
#
#   peer-A 10.0.0.10 (AS 65011, MED 50, hosts 203.0.113.1) --e322i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65011, MED 100)                   --e322j 10.0.1.1
#   client 10.0.2.10                                       --e322k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e322
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip addr add 203.0.113.1/32 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1
nsadd $T-c; vlink ${T}k $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0
innns $T-c ip route add default via 10.0.2.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
    ${T}k { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65011; import accept-all; }
    }
}
EOF

birdmed() { # <file> <routerid> <peer-gw> <med>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor $3 as 65001; ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_med = $4; accept; } reject; }; }; }
EOF
}
birdmed "$RUNDIR/bird-a.conf" 10.0.0.10 10.0.0.1 50
birdmed "$RUNDIR/bird-b.conf" 10.0.1.10 10.0.1.1 100

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "a 10.0.0.1" "b 10.0.1.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED (both AS 65011)" || { fail "sessions not up"; finish; exit 1; }

section "lower MED (peer-A, 50) wins"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.0\.0\.10" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 installed via peer-A (10.0.0.10, MED 50)" || { fail "lower-MED path did not win"; rib|grep 203|sed 's/^/  /'; }
n=$(rib | grep -cE "^203\.0\.113\.0/24[[:space:]]"); [ "$n" = "1" ] && pass "installed exactly once" || fail "installed $n times"

section "DATA PLANE: client forwards via the lower-MED peer (which hosts the dest)"
expect_ping "client -> 203.0.113.1 (via peer-A)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
