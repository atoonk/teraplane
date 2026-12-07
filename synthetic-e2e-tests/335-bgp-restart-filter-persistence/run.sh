#!/usr/bin/env bash
# 335 - a deny must still deny after the speaker comes back.
#
# Every restart path in the suite was exercised with an accept-everything filter,
# so nothing ever proved that a RESTARTED speaker re-installs the rules that
# block. The failure this guards against is specific and quiet: filters are
# installed by the daemon at startup, and gobgp's own default before they land is
# accept-all -- so a speaker that adds its peers before its filters, or fails to
# reinstall them at all, comes back up with sessions that establish, routes that
# flow, and no filtering. The router looks healthy. It is not.
#
# Two restarts are covered, because they are different code paths:
#   1. kill -9 the daemon and relaunch from the same config + state dir.
#   2. change local-as live, which restarts the in-process speaker without the
#      daemon going anywhere (bgp.NeedsRestart).
#
# After each, the denied prefix is polled CONTINUOUSLY for several seconds rather
# than checked once: a filter installed late would show up as the route appearing
# and then vanishing, which a single late check would miss entirely.
#
# What this lab does NOT prove: that filters are installed before peers are added
# within the daemon. A real session takes seconds to establish while the policy
# install takes microseconds, so that ordering is invisible from out here -- it is
# pinned by TestReconcileRefusesAPeerTheFiltersDoNotCover instead. What this lab
# proves is that a restarted speaker ends up ENFORCING, which is the part a
# restart can silently get wrong.
#
#   peer/BIRD 10.0.0.10 (AS 65010): 203.0.113.0/24 (allowed), 198.51.100.0/24 (denied)
#     --e335i 10.0.0.1 teraplane --e335j 10.0.1.1 -- client 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit "$E2E_SKIP"; }
T=e335
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"

section "Topology: a BIRD peer announcing one allowed and one denied prefix"
nsadd $T-r; nsadd $T-c
vlink ${T}i $T-r eth0
vlink ${T}j $T-c eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip route add default via 10.0.0.1
innns $T-c ip addr add 10.0.1.10/24 dev eth0
innns $T-c ip route add default via 10.0.1.1

apply() { # <local-as> <peer-as>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as $1;
        router-id 10.0.0.1;
        filter cust { deny 198.51.100.0/24; permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import cust; }
    }
}
EOF
}

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane { local as 65010; neighbor 10.0.0.1 as %LOCALAS%; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
birdconf() { sed "s/%LOCALAS%/$1/" "$RUNDIR/bird.conf" > "$RUNDIR/bird.live.conf"; }

apply 65001
birdconf 65001
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
FIRST=${_PIDS[-1]}
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.live.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
established() { for i in $(seq 1 120); do bgp | grep -qE "ESTABLISHED" && return 0; sleep 0.5; done; return 1; }
have() { for i in $(seq 1 40); do rib | grep -qE "^$1[[:space:]]+bgp" && return 0; sleep 0.25; done; return 1; }
# never: poll for N seconds; fail the moment the prefix EVER appears. A filter
# installed a beat late shows up here and nowhere else.
never() { # <prefix-re> <seconds>
	local end=$(( SECONDS + $2 ))
	while [ $SECONDS -lt $end ]; do
		rib | grep -qE "^$1[[:space:]]+bgp" && return 1
		sleep 0.2
	done
	return 0
}

section "before any restart: the filter works"
established && pass "session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail -5; finish; exit 1; }
have "203\.0\.113\.0/24" && pass "203.0.113.0/24 accepted (permitted)" || fail "the permitted prefix never arrived"
never "198\.51\.100\.0/24" 3 && pass "198.51.100.0/24 denied" || fail "the denied prefix was accepted before any restart"
expect_noping "client -/-> 198.51.100.1 (denied, no route)" $T-c 198.51.100.1

section "HARD-KILL the daemon and relaunch from the same config + state dir"
kill -9 "$FIRST" 2>/dev/null
for i in $(seq 1 30); do kill -0 "$FIRST" 2>/dev/null || break; sleep 0.1; done
rm -f "$SOCK"
kill -0 "$FIRST" 2>/dev/null && fail "the daemon survived kill -9" || pass "the daemon is dead (hard-killed)"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not restart"; finish; exit 1; }
established && pass "session re-established after the restart" || { fail "no session after restart"; finish; exit 1; }
have "203\.0\.113\.0/24" && pass "203.0.113.0/24 relearned after the restart" || fail "the permitted prefix did not come back"
never "198\.51\.100\.0/24" 10 && pass "198.51.100.0/24 NEVER appeared during 10s after the restart (the deny was reinstalled before the session came up)" || fail "LEAK: the denied prefix was accepted after the restart"

section "the restarted speaker reports its filters as enforcing"
bgp | grep -qiE "^!!" && fail "show bgp reports a filter fault after the restart" || pass "show bgp reports no filter fault"
rc "$SOCK" show bgp neighbor 10.0.0.10 filters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "198\.51\.100\.0/24" \
	&& pass "the installed policy still carries the deny" || fail "the deny is missing from the installed policy"

section "restart the SPEAKER live (local-as change) -- the deny must survive that too"
apply 65003
birdconf 65003
BIRDC configure >/dev/null 2>&1 || true
innns $T-r pkill -f "bird -f -c $RUNDIR/bird.live.conf" 2>/dev/null
innns $T-r bird -f -c "$RUNDIR/bird.live.conf" -s "$RUNDIR/bird.ctl" >>"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment local-as-change >/dev/null 2>&1
established && pass "session re-established after the local-as change" || { fail "no session after the speaker restart"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail -5; finish; exit 1; }
have "203\.0\.113\.0/24" && pass "203.0.113.0/24 relearned by the restarted speaker" || fail "the permitted prefix did not come back"
never "198\.51\.100\.0/24" 8 && pass "198.51.100.0/24 NEVER appeared during 8s (the restarted speaker reinstalled the deny)" || fail "LEAK: the denied prefix was accepted after the speaker restart"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
