#!/usr/bin/env bash
# 294 - static vs iBGP for the same prefix. Static (distance 1) beats iBGP (distance
# 200) by a much wider margin than eBGP; remove the static and the iBGP route
# (bgp-ibgp/200) takes over; re-add and static reclaims. Data-plane proven with a
# black-hole static next-hop vs an iBGP peer that actually hosts the destination.
#
#   iBGP peer 10.0.0.10 (AS 65001, hosts 203.0.113.1) --e294i 10.0.0.1  teraplane
#   blackhole-nh 10.0.9.9 (static next-hop, drops)    --e294j 10.0.9.1
#   client 10.0.2.10                                  --e294k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e294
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
        neighbor 10.0.0.10 { peer-as 65001; import accept-all; }
    }
}
EOF
}

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65001; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; next hop self; };
}
EOF

apply with-static
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
for pair in "p 10.0.0.1" "h 10.0.9.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }
active_src() { rib | grep -E "^203\.0\.113\.0/24[[:space:]]" | grep -E "active" | awk '{print $2}'; }

section "session establishes + iBGP route received"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp-ibgp[[:space:]]+200" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "iBGP candidate present at distance 200" || { fail "iBGP route not received"; rib|grep 203|sed 's/^/  /'; finish; exit 1; }

section "1. static (dist 1) WINS over iBGP (dist 200)"
rib | grep -E "^203\.0\.113\.0/24[[:space:]]+static[[:space:]]+1[[:space:]]" | grep -q active && pass "static is active" || { fail "static not active"; rib|grep 203|sed 's/^/  /'; }
rib | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp-ibgp[[:space:]]+200[[:space:]]" | grep -q shadowed && pass "iBGP is shadowed by static" || { fail "iBGP not shadowed"; rib|grep 203|sed 's/^/  /'; }
expect_noping "client -/-> 203.0.113.1 (static blackhole wins)" $T-c 203.0.113.1

section "2. remove static -> iBGP takes over"
reload "" no-static
[ "$(active_src)" = "bgp-ibgp" ] && pass "iBGP is now active" || { fail "iBGP did not take over"; rib|grep 203|sed 's/^/  /'; }
expect_ping "client -> 203.0.113.1 (iBGP route now forwards)" $T-c 203.0.113.1

section "3. re-add static -> static reclaims"
reload with-static re-add-static
[ "$(active_src)" = "static" ] && pass "static reclaimed the FIB" || { fail "static did not reclaim"; rib|grep 203|sed 's/^/  /'; }
expect_noping "client -/-> 203.0.113.1 (static blackhole wins again)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
