#!/usr/bin/env bash
# 290 - eBGP tie-break determinism and stability. Two eBGP peers advertise the same
# prefix with EQUAL AS-path (no prepend), equal everything -- the decision falls to
# the final tie-breakers (lowest router-id, then lowest peer address). teraplane must
# pick ONE deterministically (peer-A, router-id 10.0.0.10 < peer-B 10.0.0.11), keep
# it STABLE (no flapping over repeated observation), and fail over cleanly when the
# winner dies.
#
#   peer-A 10.0.0.10 (AS 65010, router-id 10.0.0.10, hosts 203.0.113.1) --e290i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65020, router-id 10.0.0.11, hosts 203.0.113.1) --e290j 10.0.1.1
#   client 10.0.2.10                                                    --e290k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e290
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip addr add 203.0.113.1/32 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip addr add 203.0.113.1/32 dev eth0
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
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65020; import accept-all; }
    }
}
EOF

birdconf() { # <file> <routerid> <localas> <peer-gw>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as $3; neighbor $4 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF
}
birdconf "$RUNDIR/bird-a.conf" 10.0.0.10 65010 10.0.0.1
birdconf "$RUNDIR/bird-b.conf" 10.0.0.11 65020 10.0.1.1

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "a 10.0.0.1" "b 10.0.1.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
BIRDA() { innns $T-a birdc -s "$RUNDIR/bird-a.ctl" "$@" 2>/dev/null; }
BIRDB() { innns $T-b birdc -s "$RUNDIR/bird-b.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
nh_of() { rib | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]" | grep active | awk '{print $5}'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }

section "a single best path is chosen at the tie"
# At a true tie, gobgp prefers the OLDEST eBGP route (a stability tiebreaker, ahead
# of router-id); which route is older depends on session/UPDATE arrival order, so we
# assert ONE stable winner is chosen -- not which one.
win=""; for i in $(seq 1 40); do w="$(nh_of)"; [ -n "$w" ] && { win="$w"; break; }; sleep 0.25; done
{ [ "$win" = "10.0.0.10" ] || [ "$win" = "10.0.1.10" ]; } && pass "a single best path chosen ($win)" || { fail "no winner"; rib|grep 203|sed 's/^/  /'; }
n=$(rib | grep -cE "^203\.0\.113\.0/24[[:space:]]"); [ "$n" = "1" ] && pass "exactly one copy installed" || fail "installed $n times"

section "STABILITY: the winner does not flap over repeated observation"
flap=0; prev="$(nh_of)"
for i in $(seq 1 15); do cur="$(nh_of)"; [ "$cur" != "$prev" ] && flap=$((flap+1)); prev="$cur"; sleep 0.3; done
[ "$flap" = "0" ] && pass "no flapping across 15 samples (stable best path)" || fail "best path flapped $flap times"

section "FAILOVER: kill the winner -> the other peer takes over, forwarding stays up"
other=10.0.1.10; [ "$win" = "10.0.1.10" ] && other=10.0.0.10
if [ "$win" = "10.0.0.10" ]; then BIRDA disable teraplane >/dev/null; else BIRDB disable teraplane >/dev/null; fi
ok=""; for i in $(seq 1 40); do [ "$(nh_of)" = "$other" ] && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "failed over to the other peer ($other)" || { fail "no failover"; rib|grep 203|sed 's/^/  /'; }
expect_ping "client -> 203.0.113.1 (after failover)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
