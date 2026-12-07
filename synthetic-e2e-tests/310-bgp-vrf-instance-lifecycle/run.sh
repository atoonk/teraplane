#!/usr/bin/env bash
# 310 - per-table BGP speaker LIFECYCLE. With one speaker per table, adding a
# neighbor in a NEW table must spin up a new speaker live (without touching other
# tables' speakers), and removing a table's last neighbor must stop its speaker and
# withdraw only that table's learned routes. Exercises the engine's manager-set diff
# (applyBGPLocked create/stop-per-table + clearBGPTableLocked).
#
#   peerA 10.0.0.10 (AS 65011, announces 203.0.113.0/24) --e310i[A] 10.0.0.1  teraplane
#   peerB 10.0.1.10 (AS 65021, announces 198.51.100.0/24)--e310j[B] 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e310
SOCK="$RUNDIR/$T.sock"

section "Topology: table A peer up front, table B added later"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1

# teraplane config parameterized by whether table B has its neighbor ($1 non-empty).
apply() { # <with-B>
	local nbrB=""
	[ -n "$1" ] && nbrB="        neighbor 10.0.1.10 { peer-as 65021; table B; import accept-all; }"
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table A; address 10.0.0.1/24; }
    ${T}j { driver afpacket; table B; address 10.0.1.1/24; }
}
routing {
    table main { } table A { } table B { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; table A; import accept-all; }
$nbrB
    }
}
EOF
}

birdconf() { cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $4 blackhole; }
protocol bgp teraplane { local as $3; neighbor $5 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
birdconf "$RUNDIR/bird-a.conf" 10.0.0.10 65011 203.0.113.0/24  10.0.0.1
birdconf "$RUNDIR/bird-b.conf" 10.0.1.10 65021 198.51.100.0/24 10.0.1.1

apply ""   # start with table A only
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ribA() { rc "$SOCK" show rib -table A 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ribB() { rc "$SOCK" show rib -table B 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }

section "1. only table A's speaker runs; table B has no session"
for i in $(seq 1 60); do bgp | grep -qE "10\.0\.0\.10.*ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "10\.0\.0\.10.*ESTABLISHED" && pass "table A neighbor ESTABLISHED" || { fail "A not up"; bgp|sed 's/^/  /'; finish; exit 1; }
if bgp | grep -qE "10\.0\.1\.10"; then fail "table B neighbor exists before it was added"; else pass "no table B session yet"; fi
ok=""; for i in $(seq 1 40); do ribA | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "table A learned 203.0.113.0/24" || fail "A route missing"

section "2. add table B's neighbor live -> a NEW speaker starts, learns into B only"
reload with-B add-table-B
for i in $(seq 1 60); do bgp | grep -qE "10\.0\.1\.10.*ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "10\.0\.1\.10.*ESTABLISHED" && pass "table B neighbor ESTABLISHED (new speaker started live)" || { fail "B not up"; bgp|sed 's/^/  /'; }
ok=""; for i in $(seq 1 40); do ribB | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "table B learned 198.51.100.0/24" || { fail "B route missing"; ribB|sed 's/^/  /'; }
ribA | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && pass "table A route still present (A speaker untouched)" || fail "A route lost when B added"
if ribA | grep -qE "198\.51\.100"; then fail "B's route leaked into A"; else pass "no cross-table leak (B route not in A)"; fi

section "3. remove table B's neighbor live -> its speaker stops, only B's routes clear"
reload "" remove-table-B
gone=""; for i in $(seq 1 40); do bgp | grep -qE "10\.0\.1\.10" || { gone=1; break; }; sleep 0.25; done
[ -n "$gone" ] && pass "table B session removed" || { fail "B session lingered"; bgp|sed 's/^/  /'; }
if ribB | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp"; then fail "table B route lingered after speaker stop"; else pass "table B route withdrawn (clearBGPTableLocked)"; fi
ribA | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && pass "table A route survived B's removal" || fail "A route lost when B removed"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
