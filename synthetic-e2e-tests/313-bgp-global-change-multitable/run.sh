#!/usr/bin/env bash
# 313 - a global BGP parameter change restarts EVERY table's speaker. With one
# speaker per table, changing a shared global (here router-id) must restart all of
# them, re-establish every session, and re-learn every table's routes -- with no
# stale routes left behind. Exercises applyBGPLocked's restart-all + clearBGPTableLocked
# path across multiple instances.
#
#   peerA 10.0.0.10 [A] (announces 203.0.113.0/24) --e313i[A] 10.0.0.1  teraplane
#   peerB 10.1.0.10 [B] (announces 198.51.100.0/24)--e313j[B] 10.1.0.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e313
SOCK="$RUNDIR/$T.sock"

section "Topology: two tables, each with a peer"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.1.0.10/24 dev eth0
innns $T-b ip route add default via 10.1.0.1

apply() { # <router-id>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table A; address 10.0.0.1/24; }
    ${T}j { driver afpacket; table B; address 10.1.0.1/24; }
}
routing {
    table main { } table A { } table B { }
    bgp {
        local-as 65001; router-id $1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; table A; import accept-all; }
        neighbor 10.1.0.10 { peer-as 65021; table B; import accept-all; }
    }
}
EOF
}
birdc_() { cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $4 blackhole; }
protocol bgp teraplane { local as $3; neighbor $5 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
birdc_ "$RUNDIR/bird-a.conf" 10.0.0.10 65011 203.0.113.0/24  10.0.0.1
birdc_ "$RUNDIR/bird-b.conf" 10.1.0.10 65021 198.51.100.0/24 10.1.0.1

apply 10.0.0.1
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ribA() { rc "$SOCK" show rib -table A 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ribB() { rc "$SOCK" show rib -table B 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
both_up() { [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ]; }
learned() { ribA | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && ribB | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp"; }

section "both tables learn their routes"
for i in $(seq 1 60); do both_up && break; sleep 0.5; done
both_up && pass "both sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }
ok=""; for i in $(seq 1 40); do learned && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "table A and table B each learned their prefix" || { fail "routes missing pre-change"; ribA|grep bgp|sed 's/^/  A: /'; ribB|grep bgp|sed 's/^/  B: /'; }
bgp | grep -qE "router-id 10\.0\.0\.1\b" && pass "router-id is 10.0.0.1" || info "router-id line: $(bgp|head -1)"

section "change router-id (global) -> ALL speakers restart and re-learn"
apply 10.0.0.9
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment change-router-id >/dev/null 2>&1
sleep 1
for i in $(seq 1 60); do bgp | grep -qE "router-id 10\.0\.0\.9\b" && break; sleep 0.5; done
bgp | grep -qE "router-id 10\.0\.0\.9\b" && pass "router-id changed to 10.0.0.9 (speakers restarted)" || { fail "router-id did not change"; bgp|head -1|sed 's/^/  /'; }
for i in $(seq 1 60); do both_up && break; sleep 0.5; done
both_up && pass "both sessions re-ESTABLISHED after restart" || { fail "sessions did not recover"; bgp|sed 's/^/  /'; }
ok=""; for i in $(seq 1 40); do learned && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "both tables re-learned their prefix after the restart" || { fail "routes not re-learned"; ribA|grep bgp|sed 's/^/  A: /'; ribB|grep bgp|sed 's/^/  B: /'; }

section "no stale/duplicate routes after the restart"
na=$(ribA | grep -cE "^203\.0\.113\.0/24[[:space:]]+bgp"); [ "$na" = "1" ] && pass "table A has exactly one copy" || fail "table A has $na copies"
nb=$(ribB | grep -cE "^198\.51\.100\.0/24[[:space:]]+bgp"); [ "$nb" = "1" ] && pass "table B has exactly one copy" || fail "table B has $nb copies"
if ribA | grep -qE "198\.51\.100"; then fail "B's route leaked into A after restart"; else pass "no cross-table leak after restart"; fi

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
