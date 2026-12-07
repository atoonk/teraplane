#!/usr/bin/env bash
# 424 — If-Match has to be checked by whoever holds the lock.
#
# Two automation systems share one router: a routing daemon writing routes and
# an operator committing config. Both read the generation, both send
# `If-Match: "<gen>"` so that whoever is second is told to re-read. That is the
# entire point of the header.
#
# It did not work. The generation was compared in the HTTP handler and the
# commit happened afterwards, with nothing holding the two together, so two
# clients holding the same generation both passed the check and both applied --
# the second writing on top of a config it had never seen. The comparison now
# happens inside the engine, under the same lock as the commit.
#
# Unit tests prove the property. This proves it against a real daemon over the
# real socket, because the failure is a race between requests and the thing
# that made it invisible in review was exactly that each request, read on its
# own, looked correct.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-120}"
source "$(dirname "$0")/../lib/common.sh"
T=e424
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

section "Topology: one interface, a routing table, and one API socket"
nsadd $T-l
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; }
}
routing { table main {
    route 10.70.0.0/24 { next-hop 10.0.0.10; }
} }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not start"; finish; exit 1; }

gen() { api "$SOCK" http://localhost/v1/status | sed -n 's/.*"generation":\([0-9]*\).*/\1/p'; }

G=$(gen)
[ -n "$G" ] && pass "the router reports a generation ($G)" || { fail "no generation in /v1/status"; finish; exit 1; }

section "1. Racing clients: one wins, the rest are told to re-read"
# Eight clients, all holding generation $G, all adding a DIFFERENT route, all
# asserting that nothing has changed since they read it. At most one of those
# assertions can still be true by the time the change lands.
RACE="$RUNDIR/$T-race"
rm -rf "$RACE"; mkdir -p "$RACE"
RACERS=()
for i in $(seq 1 8); do
	(
		code=$(curl -s -o "$RACE/body.$i" -w '%{http_code}' --unix-socket "$SOCK" \
			-X POST -H 'Content-Type: application/json' -H "If-Match: \"$G\"" \
			-d "{\"prefix\":\"10.1$i.0.0/24\",\"nextHop\":\"10.0.0.10\"}" \
			http://localhost/v1/routes)
		echo "$code" >"$RACE/code.$i"
	) &
	RACERS+=($!)
done
# Wait for the racers BY PID. A bare `wait` also waits on common.sh's watchdog
# subshell, which does not exit until the scenario timeout -- the run then dies
# at the watchdog rather than reporting anything.
wait "${RACERS[@]}"

WON=$(grep -l '^201$' "$RACE"/code.* 2>/dev/null | wc -l)
LOST=$(grep -l '^412$' "$RACE"/code.* 2>/dev/null | wc -l)
OTHER=$(grep -Lx '201\|412' "$RACE"/code.* 2>/dev/null | wc -l)
info "8 racers at generation $G: $WON accepted, $LOST told 412, $OTHER other"
if [ "$WON" -eq 1 ]; then
	pass "exactly one racer committed"
else
	fail "$WON racers committed while all 8 asserted generation $G -- every winner past the first overwrote a config it never saw"
fi
[ "$LOST" -eq 7 ] && pass "the other seven were told 412 Precondition Failed" \
	|| fail "$LOST racers got 412, expected 7"
[ "$OTHER" -eq 0 ] && pass "no racer got an unexpected status" \
	|| fail "$OTHER racers got something other than 201/412: $(cat "$RACE"/code.* | sort | uniq -c | tr '\n' ' ')"

NEWG=$(gen)
[ "$NEWG" -eq $((G + 1)) ] && pass "the generation advanced exactly once ($G -> $NEWG)" \
	|| fail "generation went $G -> $NEWG: more than one commit landed"

# And the router actually has ONE of the eight routes, not several.
COUNT=0
for i in $(seq 1 8); do
	api "$SOCK" "http://localhost/v1/state/routes?table=main" | grep -q "10.1$i.0.0/24" && COUNT=$((COUNT + 1))
done
[ "$COUNT" -eq 1 ] && pass "exactly one of the eight routes is in the FIB" \
	|| fail "$COUNT of the eight racing routes are in the FIB"

section "2. A guard that holds is not in the way"
G=$(gen)
CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" \
	-X POST -H 'Content-Type: application/json' -H "If-Match: \"$G\"" \
	-d '{"prefix":"10.80.0.0/24","nextHop":"10.0.0.10"}' http://localhost/v1/routes)
[ "$CODE" = "201" ] && pass "a current generation is accepted ($CODE)" \
	|| fail "a current generation was refused: $CODE"

CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" \
	-X POST -H 'Content-Type: application/json' \
	-d '{"prefix":"10.81.0.0/24","nextHop":"10.0.0.10"}' http://localhost/v1/routes)
[ "$CODE" = "201" ] && pass "no If-Match at all still works (it is optional)" \
	|| fail "a request without If-Match was refused: $CODE"

section "3. Every config-changing call honours it, not just route add"
G=$(gen)
STALE=$((G + 99))
check412() { # <name> <curl args...>
	local name="$1"; shift
	local code
	code=$(curl -s -o "$RUNDIR/$T-out" -w '%{http_code}' --unix-socket "$SOCK" \
		-H "If-Match: \"$STALE\"" "$@")
	if [ "$code" = "412" ]; then
		grep -q "generation is $G" "$RUNDIR/$T-out" \
			&& pass "$name: 412, and it says the generation is $G so the client can retry" \
			|| fail "$name: 412 but does not report the current generation: $(cat "$RUNDIR/$T-out")"
	else
		fail "$name: got $code with a stale If-Match, want 412 -- the header is accepted and ignored"
	fi
}
check412 "PUT /v1/config/candidate"  -X PUT --data-binary @"$RUNDIR/teraplane.conf" http://localhost/v1/config/candidate
check412 "PATCH /v1/config/candidate" -X PATCH -d 'set routing table main route 10.82.0.0/24 next-hop 10.0.0.10' http://localhost/v1/config/candidate
check412 "POST /v1/config/commit"     -X POST -H 'Content-Type: application/json' -d '{"comment":"x"}' http://localhost/v1/config/commit
check412 "POST /v1/config/discard"    -X POST http://localhost/v1/config/discard
check412 "POST /v1/config/rollback/0" -X POST http://localhost/v1/config/rollback/0
check412 "POST /v1/routes"            -X POST -H 'Content-Type: application/json' -d '{"prefix":"10.83.0.0/24","nextHop":"10.0.0.10"}' http://localhost/v1/routes
check412 "POST /v1/routes:batch"      -X POST -H 'Content-Type: application/json' -d '{"table":"main","routes":[{"prefix":"10.84.0.0/24","nextHop":"10.0.0.10"}]}' http://localhost/v1/routes:batch
check412 "DELETE /v1/routes/main/..." -X DELETE 'http://localhost/v1/routes/main/10.70.0.0%2f24'

[ "$(gen)" = "$G" ] && pass "none of the refused calls changed the configuration" \
	|| fail "a call refused with 412 changed the generation anyway ($G -> $(gen))"

section "4. A stale delete is told it is stale, not that the route is gone"
# The distinction decides what a routing daemon does next: re-read and retry,
# or conclude the withdrawal already took.
G=$(gen)
api "$SOCK" -X DELETE 'http://localhost/v1/routes/main/10.70.0.0%2f24' >/dev/null
CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" -H "If-Match: \"$G\"" \
	-X DELETE 'http://localhost/v1/routes/main/10.70.0.0%2f24')
[ "$CODE" = "412" ] && pass "deleting an already-deleted route with a stale guard is 412, not 404" \
	|| fail "got $CODE, want 412: a stale caller was told the route was missing instead of that it is behind"

section "5. The router is still healthy after all of that"
api "$SOCK" http://localhost/v1/status | grep -q generation \
	&& pass "the daemon is still serving" \
	|| fail "the daemon stopped answering"

finish
