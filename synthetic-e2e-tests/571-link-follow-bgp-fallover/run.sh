#!/usr/bin/env bash
# 571 - Link hold of a directly connected BGP neighbor: a session does not
# stay up, or come up, over a link routing is not using.
#
#   BIRD A 65010 10.0.0.10 --veth-- e571a 10.0.0.1 (Teraplane 65001)
#   BIRD B 65020 10.0.1.10 --veth-- e571b 10.0.1.1
#
# A announces 192.0.2.0/24; Teraplane passes it on to B. Hold time 90 s on
# both sides, so nothing but the hold can end the session to A in the bounds
# below.
#   - A's eth0 down (e571a without carrier): within GONE_BOUND_S A is shown
#     `IDLE (link down on e571a)`, its route has left the RIB and B, and the
#     session to B is up;
#   - A's eth0 up: the session comes back by itself and B has the prefix;
#   - down, up and down again inside the up hold, then up into a hold that
#     damping has made seconds long: A stays held and B never has the prefix
#     until routing uses the link again, and then has it;
#   - the session to B never bounces (BIRD B's own record of it).
# Each step waits for the whole expected state (A, B, B's route, the RIB) under
# one deadline. B's BIRD is asked present / absent / error: a query that fails
# is neither. Before the hold existed the session to A stayed Established for
# the hold time and B kept the prefix.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e571
SOCK="$RUNDIR/$T.sock"
GONE_BOUND_S=${GONE_BOUND_S:-1}
# The up hold (1 s, longer once damped), then a connection and the OPEN
# exchange with a BIRD that retries every 2 s.
RETURN_BOUND_S=${RETURN_BOUND_S:-30}
PA=10.0.0.10 PB=10.0.1.10 LEARNED=192.0.2.0/24

section "Topology: two directly connected peers on two interfaces"
nsadd $T-ra; nsadd $T-rb
vlink ${T}a $T-ra eth0
vlink ${T}b $T-rb eth0
innns $T-ra ip addr add $PA/24 dev eth0
innns $T-ra ip addr add 192.0.2.1/24 dev eth0
innns $T-rb ip addr add $PB/24 dev eth0

bird_conf() { # <rid> <as> <peer> <export filter>
	cat <<CONF
router id $1;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as $2;
    neighbor $3 as 65001;
    hold time 90;
    connect delay time 1;
    connect retry time 2;
    ipv4 { import all; export $4; };
}
CONF
}
bird_conf $PA 65010 10.0.0.1 "filter { if net = $LEARNED then accept; reject; }" >"$RUNDIR/birda.conf"
bird_conf $PB 65020 10.0.1.1 "none" >"$RUNDIR/birdb.conf"

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor $PA { peer-as 65010; import accept-all; export accept-all; }
        neighbor $PB { peer-as 65020; import accept-all; export accept-all; }
    }
}
CONF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-ra ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-rb ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-ra bird -f -c "$RUNDIR/birda.conf" -s "$RUNDIR/birda.ctl" >"$RUNDIR/birda.log" 2>&1 & _PIDS+=($!)
innns $T-rb bird -f -c "$RUNDIR/birdb.conf" -s "$RUNDIR/birdb.ctl" >"$RUNDIR/birdb.log" 2>&1 & _PIDS+=($!)

plain() { sed 's/\x1b\[[0-9;]*m//g'; }
neighbor() { rc "$SOCK" show bgp neighbor "$1" 2>/dev/null | plain; }
# A neighbor's session as `show bgp` lists it: up, held:<why> (how long is
# left out), another state by its name, or error when there is no answer or
# no row.
session() {
	local o row
	o=$(rc "$SOCK" show bgp 2>/dev/null | plain) || { echo error; return; }
	row=$(printf '%s\n' "$o" | awk -v n="$1" '$1 == n')
	case "$row" in
	"") echo error ;;
	*ESTABLISHED*) echo up ;;
	*"IDLE (not started"*) echo not-started ;;
	*"IDLE ("*) printf '%s\n' "$row" | sed -E 's/.*IDLE \((.*)[,;] held [0-9hms]+\).*/held:\1/' ;;
	*) printf '%s\n' "$row" | awk '{print $4}' ;;
	esac
}
# What B's BIRD says of the prefix: present, absent, or error (no answer, or
# one that is not BIRD's). birdc exits 1 for "Network not found" too: its
# words decide.
b_route() {
	local o
	o=$(innns $T-rb birdc -s "$RUNDIR/birdb.ctl" show route "$LEARNED" 2>&1)
	if printf '%s\n' "$o" | grep -q "^${LEARNED//./\\.}"; then echo present
	elif printf '%s\n' "$o" | grep -q "^Network not found"; then echo absent
	else echo error; fi
}
# Whether Teraplane's RIB has A's route: yes, no, or error.
rib_route() {
	local o
	o=$(rc "$SOCK" show rib 2>/dev/null | plain) || { echo error; return; }
	# An answer that is the RIB's has B's connected subnet in it: only then
	# is A's route not being there an answer too.
	printf '%s\n' "$o" | grep -qE "^10\.0\.1\.0/24[[:space:]]+connected" || { echo error; return; }
	if printf '%s\n' "$o" | grep -qE "^${LEARNED//./\\.}[[:space:]]+bgp"; then echo yes; else echo no; fi
}
# The whole state in one line, and a wait for all of it under one deadline.
state() { echo "A=$(session $PA) B=$(session $PB) at-B=$(b_route) rib=$(rib_route)"; }
state_is() { LAST_STATE=$(state); [ "$LAST_STATE" = "$1" ]; }
expect_state() { # <desc> <seconds> <state>
	if wait_for "$2" state_is "$3"; then pass "$1: $3 (${WAIT_ELAPSED_MS}ms)"
	else fail "$1: want '$3' within $2 s, have '$LAST_STATE'"; fi
}
# stays <desc> <seconds> <state>: the state is that one at every look.
stays() {
	local end=$((SECONDS + $2)) n=0
	while [ $SECONDS -lt $end ]; do
		state_is "$3" || { fail "$1: '$LAST_STATE' at look $n, want '$3' throughout"; return; }
		n=$((n + 1))
	done
	pass "$1: $3 at each of $n looks in $2 s"
}
# When BIRD B's session last changed state, by its own record.
b_since() { innns $T-rb birdc -s "$RUNDIR/birdb.ctl" show protocols teraplane 2>/dev/null | awk '$1 == "teraplane" {print $5, $6}'; }
ifrow() { rc "$SOCK" show interfaces 2>/dev/null | plain | awk -v n="$1" '$1 == n'; }
in_hold() { ifrow ${T}a | grep -q "up(hold-up"; }

UP="A=up B=up at-B=present rib=yes"
DOWN="A=held:link down on ${T}a B=up at-B=absent rib=no"
HOLD="A=held:${T}a is up, in hold-up B=up at-B=absent rib=no"

section "both sessions Established, A's prefix passed on to B"
expect_state "sessions up and A's prefix at B" 60 "$UP"
neighbor $PA | grep -qE "negotiated-hold 90s" && pass "hold time 90 s negotiated with A" ||
	fail "hold time with A: $(neighbor $PA | grep timers)"
B_SINCE=$(b_since)
[ -n "$B_SINCE" ] && info "BIRD B: session Established since $B_SINCE" || fail "BIRD B does not say since when its session is up"

section "A's link lost (its eth0 down): A held and its route gone from B within ${GONE_BOUND_S} s"
innns $T-ra ip link set eth0 down
expect_state "A held, its route withdrawn" "$GONE_BOUND_S" "$DOWN"
neighbor $PA | grep -qE "^state: +IDLE \(link down on ${T}a" && pass "show bgp neighbor: IDLE (link down on ${T}a)" ||
	fail "show bgp neighbor: $(neighbor $PA | grep -i '^state')"
neighbor $PA | grep -q "not shut down: it starts by itself when ${T}a is up and routed again" && pass "show bgp neighbor says it is not shut down, and what it waits for" ||
	fail "show bgp neighbor does not say the hold is no shutdown: $(neighbor $PA | grep -A1 -i '^state' | tr '\n' ' ')"
grep -q "bgp: neighbor held: link down on ${T}a" "$LASTLOG" && pass "the hold is logged with its interface" || fail "no log line for the hold"
stays "held for as long as the link is down" 5 "$DOWN"

section "A's link back: the session returns by itself, and B has the prefix again"
innns $T-ra ip link set eth0 up
expect_state "session to A back, its route at B" "$RETURN_BOUND_S" "$UP"
grep -q "bgp: neighbor hold released" "$LASTLOG" && pass "the release is logged" || fail "no log line for the release"

section "down, up and down inside the up hold: A stays held, nothing is passed on"
innns $T-ra ip link set eth0 down
expect_state "A held again" "$GONE_BOUND_S" "$DOWN"
innns $T-ra ip link set eth0 up
expect_state "A up and in its hold: still held" 2 "$HOLD"
innns $T-ra ip link set eth0 down
expect_state "A down again inside the hold: still held" 2 "$DOWN"
stays "nothing came back over the link that flapped" 2 "$DOWN"

section "up into a damped hold of seconds: no session and no route until routing uses the link"
# The flaps above lengthened A's up hold (damping: 1, 2, 4, 8 s).
innns $T-ra ip link set eth0 up
expect_state "A up and in its hold: held" 2 "$HOLD"
info "$(ifrow ${T}a)"
looks=0 bad=""
while in_hold; do
	state_is "$HOLD" || { in_hold && bad="$LAST_STATE"; break; }
	looks=$((looks + 1))
done
[ -z "$bad" ] && [ "$looks" -ge 3 ] && pass "held at each of $looks looks while A was in its hold" ||
	fail "in the hold: '${bad:-only $looks looks}', want '$HOLD' throughout"
expect_state "session to A back after the hold, its route at B" "$RETURN_BOUND_S" "$UP"

section "one hold per loss, and B never bounced"
[ "$(grep -c 'bgp: neighbor held: ' "$LASTLOG")" = 2 ] && pass "two holds logged for the two losses" ||
	fail "holds logged: $(grep -c 'bgp: neighbor held: ' "$LASTLOG")"
[ "$(grep -c 'bgp: neighbor hold released' "$LASTLOG")" = 2 ] && pass "two releases logged" ||
	fail "releases logged: $(grep -c 'bgp: neighbor hold released' "$LASTLOG")"
[ -n "$B_SINCE" ] && [ "$(b_since)" = "$B_SINCE" ] && pass "BIRD B: its session is the one from the start ($B_SINCE)" ||
	fail "BIRD B: session since '$(b_since)', was '$B_SINCE'"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
# The count itself, from the JSON, where it is always listed: a query that
# fails, or an answer without it, is not a count of zero.
panics=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['panics'])" 2>/dev/null)
case "$panics" in
0) pass "panics counter is zero" ;;
"") fail "show counters gave no panic count" ;;
*) fail "panics: $panics" ;;
esac
[ "$FAIL" -gt 0 ] && { rc "$SOCK" show bgp 2>/dev/null | plain | sed 's/^/    bgp: /'; neighbor $PA | sed 's/^/    A: /'; }
finish
