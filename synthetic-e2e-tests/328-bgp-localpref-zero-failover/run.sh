#!/usr/bin/env bash
# 328 - local-pref 50 (low) loses to the default 100. teraplane sets a low local-pref on
# peer-A's routes; peer-B keeps the default 100. Higher local-pref wins, so peer-B is
# chosen even though peer-A has the shorter AS-path -- a common footgun where a low value like 50 looks like
# the intuitive winner. Withdrawing peer-B then fails over to peer-A. (local-pref 0 itself is rejected at config -- the speaker treats 0 as unset.)
#
#   peer-A 10.0.0.10 (AS 65011, AS-path len 1, local-pref 50)  --e328i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65012, AS-path len 3, hosts 203.0.113.1) --e328j 10.0.1.1
#   client 10.0.2.10 --e328k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e328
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
        local-as 65001; router-id 10.0.0.1;
        filter lp50       { permit 0.0.0.0/0 orlonger then { local-pref 50; } }
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import lp50; }         # A: local-pref 50 (low)
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; }  # B: default 100
    }
}
EOF

# peer-A short AS-path (would win on AS-path); peer-B longer (prepends).
cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65012); bgp_path.prepend(65012); accept; } reject; }; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "a 10.0.0.1" "b 10.0.1.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
BIRDB() { innns $T-b birdc -s "$RUNDIR/bird-b.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
nh() { rib | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp" | grep active | awk '{print $5}'; }
wait_nh() { for i in $(seq 1 40); do [ "$(nh)" = "$1" ] && return 0; sleep 0.25; done; return 1; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }

section "low local-pref (50) loses to the default 100"
wait_nh 10.0.1.10 && pass "203.0.113.0/24 via peer-B (default 100 beats A's 50)" || { fail "low local-pref did not lose / A wrongly won"; rib|grep 203|sed 's/^/  /'; }
expect_ping "client -> 203.0.113.1 (via peer-B)" $T-c 203.0.113.1

section "withdraw peer-B -> fail over to peer-A (its route is the only one left)"
BIRDB disable teraplane >/dev/null
wait_nh 10.0.0.10 && pass "failed over to peer-A after B withdrew" || { fail "no failover to A"; rib|grep 203|sed 's/^/  /'; }
expect_ping "client -> 203.0.113.1 (now via peer-A)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
