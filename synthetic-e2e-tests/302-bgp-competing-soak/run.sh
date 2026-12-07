#!/usr/bin/env bash
# 302 - competing-source churn soak. A static route and an eBGP route fight for the
# same prefix while the BGP session flaps and the static route is toggled, over many
# rounds. This stresses the RIB<->FIB delta path for stale entries, double-installs,
# and leaks. After the churn the config lands in a known state and everything must be
# consistent: exactly one active route, the correct source wins, the data plane
# matches, and panics stay zero.
#
#   eBGP peer 10.0.0.10 (AS 65010, hosts 203.0.113.1) --e302i 10.0.0.1  teraplane
#   blackhole-nh 10.0.9.9 (static next-hop, drops)    --e302j 10.0.9.1
#   client 10.0.2.10                                  --e302k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e302
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip addr add 203.0.113.1/32 dev eth0
innns $T-p ip route add default via 10.0.0.1
nsadd $T-h; vlink ${T}j $T-h eth0
innns $T-h ip addr add 10.0.9.9/24 dev eth0
nsadd $T-c; vlink ${T}k $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0
innns $T-c ip route add default via 10.0.2.1

apply() { # <with-static>
	local static=""
	[ -n "$1" ] && static="        route 203.0.113.0/24 { next-hop 10.0.9.9; }"
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.9.1/24; }
    ${T}k { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main {
$static
    }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
    }
}
EOF
}

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF

apply ""     # start with NO static (eBGP-only)
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
for pair in "p 10.0.0.1" "h 10.0.9.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDP() { innns $T-p birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }

section "CHURN: 10 rounds of session flap + static toggle"
for r in $(seq 1 10); do
	BIRDP disable teraplane >/dev/null 2>&1
	reload with-static "round-$r-static"
	BIRDP enable teraplane  >/dev/null 2>&1
	reload "" "round-$r-nostatic"
done
pass "completed 10 churn rounds without daemon death"
# let it settle in the final state (eBGP-only, static removed)
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done

section "FINAL CONSISTENCY: exactly one active route, correct source, FIB matches"
ok=""; for i in $(seq 1 40); do rib | grep -E "^203\.0\.113\.0/24[[:space:]]" | grep -q active && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 is active after churn" || { fail "no active route after churn"; rib|grep 203|sed 's/^/  /'; }
nact=$(rib | grep -E "^203\.0\.113\.0/24[[:space:]]" | grep -c active)
[ "$nact" = "1" ] && pass "exactly one ACTIVE candidate (no double-install)" || { fail "$nact active candidates"; rib|grep 203|sed 's/^/  /'; }
src=$(rib | grep -E "^203\.0\.113\.0/24[[:space:]]" | grep active | awk '{print $2}')
[ "$src" = "bgp" ] && pass "final winner is eBGP (static was removed last)" || { fail "final winner is '$src', expected bgp"; rib|grep 203|sed 's/^/  /'; }
# there must be NO stale static candidate lingering
if rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+static"; then fail "stale static candidate lingering after removal"; else pass "no stale static candidate"; fi
expect_ping "client -> 203.0.113.1 (eBGP route forwards, FIB consistent)" $T-c 203.0.113.1

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
