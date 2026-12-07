#!/usr/bin/env bash
# 326 - a set local-pref must survive an unrelated commit AND a session flap. The
# classic bug is a policy that is applied once but lost when the policy is rebuilt on
# reconcile or when a session re-establishes and re-learns its routes. peer-A wins on
# local-pref 200 despite a longer AS-path; after an unrelated commit and after
# flapping peer-A's session, it must STILL win (local-pref re-applied each time).
#
#   peer-A 10.0.0.10 (AS 65011, AS-path len 3, local-pref 200) --e326i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65012, AS-path len 1)                 --e326j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e326
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1

apply() { # <hostname-suffix>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T$1; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter prefer-a  { permit 0.0.0.0/0 orlonger then { local-pref 200; } }
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import prefer-a; }
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; }
    }
}
EOF
}
cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65011); bgp_path.prepend(65011); accept; } reject; }; }; }
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF

apply ""
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
BIRDA() { innns $T-a birdc -s "$RUNDIR/bird-a.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
nh() { rib | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp" | grep active | awk '{print $5}'; }
wait_nh() { for i in $(seq 1 40); do [ "$(nh)" = "$1" ] && return 0; sleep 0.25; done; return 1; }

section "peer-A wins on local-pref"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
wait_nh 10.0.0.10 && pass "203.0.113.0/24 via peer-A (local-pref 200)" || { fail "A not chosen"; rib|grep 203|sed 's/^/  /'; }

section "after an UNRELATED commit, local-pref still holds (A still wins)"
apply "-x"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment unrelated >/dev/null 2>&1; sleep 2
wait_nh 10.0.0.10 && pass "A still wins after the unrelated commit (policy re-applied)" || { fail "local-pref lost on reconcile"; rib|grep 203|sed 's/^/  /'; }

section "after flapping peer-A's session, local-pref re-applies on re-learn (A wins again)"
BIRDA disable teraplane >/dev/null; sleep 1
wait_nh 10.0.1.10 && pass "failed over to peer-B while A is down" || info "B not active during A-down (may still be converging)"
BIRDA enable teraplane >/dev/null
wait_nh 10.0.0.10 && pass "A reclaims on local-pref after re-establishing" || { fail "local-pref lost after session flap"; rib|grep 203|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
