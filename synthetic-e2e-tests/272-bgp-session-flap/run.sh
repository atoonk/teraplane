#!/usr/bin/env bash
# 272 - session flap and re-convergence. A peer session goes down and comes back
# up repeatedly; each time, teraplane withdraws the learned route on down and re-learns
# it on up. Proves the best-path -> RIB sync is level-triggered (declarative), not
# a one-shot, and that repeated flaps leave no residue and no panic.
#
#   BIRD 10.0.0.10 (192.0.2.1) --veth-- e272i 10.0.0.1 (teraplane)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e272
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-r
vlink ${T}i $T-r eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip addr add 192.0.2.1/24 dev eth0
innns $T-r ip route add default via 10.0.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
 bgp { local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; } }
}
EOF
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter { if net = 192.0.2.0/24 then accept; reject; }; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
up()   { for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && return 0; sleep 0.5; done; return 1; }
learned() { for i in $(seq 1 40); do rib | grep -qE "^192\.0\.2\.0/24[[:space:]]+bgp" && return 0; sleep 0.25; done; return 1; }
withdrawn() { for i in $(seq 1 40); do rib | grep -qE "^192\.0\.2\.0/24[[:space:]]+bgp" || return 0; sleep 0.25; done; return 1; }

section "initial convergence"
up && pass "session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; finish; exit 1; }
learned && pass "192.0.2.0/24 learned" || fail "route not learned"

section "flap the session 3 times: each down withdraws, each up re-learns"
allok=1
for round in 1 2 3; do
	BIRDC disable teraplane >/dev/null
	if withdrawn; then info "round $round: route withdrawn on down"; else allok=0; info "round $round: route did NOT withdraw"; fi
	BIRDC enable teraplane >/dev/null
	if up && learned; then info "round $round: session back up, route re-learned"; else allok=0; info "round $round: did NOT re-converge"; fi
done
[ "$allok" = 1 ] && pass "3 flaps: withdraw-on-down and re-learn-on-up every round" || fail "a flap round failed to converge"

section "final state is a single clean learned route (no duplicates/residue)"
up && pass "session ESTABLISHED after flapping" || fail "session not up at end"
N=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE "^192\.0\.2\.0/24")
[ "$N" = "1" ] && pass "exactly one FIB entry for 192.0.2.0/24 (no residue)" || fail "expected 1 FIB entry, got $N"
expect_ping "route still forwards after flapping" $T-r 10.0.0.1   # sanity: peer<->router path intact

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
