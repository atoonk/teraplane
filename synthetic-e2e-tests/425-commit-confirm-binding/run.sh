#!/usr/bin/env bash
# 425 — a safety net belongs to whoever hung it.
#
# `commit -confirm 5m` says: put this change in, and if I do not come back and
# confirm it, take it out again. That promise held for one operator and quietly
# failed for two.
#
# Any commit disarms the pending confirm and re-arms against itself, and
# confirming cancelled whatever timer happened to be armed without asking whose
# it was. So: A commits with a five-minute net. B commits with a five-minute
# net. A's confirmation arrives -- and cancels B's. B's change is now
# unprotected, and every signal B can see says otherwise.
#
# The second property here is the other way a confirmed commit lost its net:
# the commit body was read only when Content-Length was positive, so a streamed
# request (any client sending a body of unknown length) had confirmSeconds
# dropped on the floor and committed with no protection at all.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-120}"
source "$(dirname "$0")/../lib/common.sh"
T=e425
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

section "Topology: one interface and a routing table"
nsadd $T-l
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not start"; finish; exit 1; }

status()  { api "$SOCK" http://localhost/v1/status; }
gen()     { status | sed -n 's/.*"generation":\([0-9]*\).*/\1/p'; }
armedgen(){ status | sed -n 's/.*"confirmGeneration":\([0-9]*\).*/\1/p'; }

# commit_confirmed <prefix> -> prints the generation it published
commit_confirmed() {
	api "$SOCK" -X PATCH -H 'Content-Type: text/plain' \
		-d "set routing table main route $1 next-hop 10.0.0.10" \
		http://localhost/v1/config/candidate >/dev/null
	api "$SOCK" -X POST -H 'Content-Type: application/json' \
		-d '{"comment":"'"$1"'","confirmSeconds":300}' \
		http://localhost/v1/config/commit | sed -n 's/.*"generation":\([0-9]*\).*/\1/p'
}

section "1. Two operators, two safety nets"
A=$(commit_confirmed 10.40.0.0/24)
B=$(commit_confirmed 10.41.0.0/24)
info "A committed generation $A, B committed generation $B"
[ -n "$A" ] && [ -n "$B" ] && [ "$A" != "$B" ] \
	&& pass "two confirmed commits landed on different generations" \
	|| { fail "the two commits did not both land (A=$A B=$B)"; finish; exit 1; }

ARMED=$(armedgen)
[ "$ARMED" = "$B" ] \
	&& pass "status says the armed timer belongs to generation $B" \
	|| fail "status reports the armed commit as '$ARMED', expected $B"

# A confirms, naming its own commit. It must not be allowed to cancel B's net.
CODE=$(curl -s -o "$RUNDIR/$T-a.out" -w '%{http_code}' --unix-socket "$SOCK" \
	-H "If-Match: \"$A\"" -X POST http://localhost/v1/config/commit/confirm)
[ "$CODE" = "412" ] \
	&& pass "A's confirmation of generation $A is refused (412)" \
	|| fail "A confirmed while B's commit was the armed one (got $CODE): B's auto-rollback is gone"

[ "$(armedgen)" = "$B" ] \
	&& pass "B's safety net is still armed" \
	|| fail "B's auto-rollback was cancelled by an operator confirming a different change"

grep -q "not the commit awaiting confirmation\|generation is $B" "$RUNDIR/$T-a.out" \
	&& pass "the refusal names the generation that IS awaiting confirmation" \
	|| fail "the refusal does not say which commit is pending: $(cat "$RUNDIR/$T-a.out")"

# B confirms its own.
CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" \
	-H "If-Match: \"$B\"" -X POST http://localhost/v1/config/commit/confirm)
[ "$CODE" = "200" ] && pass "B confirms its own commit" || fail "B could not confirm generation $B: $CODE"
[ -z "$(armedgen)" ] && pass "the timer is disarmed after the right confirmation" \
	|| fail "a timer is still armed after B confirmed: $(armedgen)"

section "2. Confirming when nothing is pending is a 409, not a 412"
# One is the caller being wrong about state; the other means somebody else
# committed. A client retries on one and re-reads on the other.
CODE=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" \
	-X POST http://localhost/v1/config/commit/confirm)
[ "$CODE" = "409" ] && pass "confirming with no pending commit is 409" \
	|| fail "got $CODE, want 409"

section "3. A streamed commit body still arms the auto-rollback"
# --data-binary @- from a pipe: Content-Length is unknown, so the request is
# chunked. The whole body used to be skipped, taking confirmSeconds with it.
api "$SOCK" -X PATCH -H 'Content-Type: text/plain' \
	-d 'set routing table main route 10.42.0.0/24 next-hop 10.0.0.10' \
	http://localhost/v1/config/candidate >/dev/null
OUT=$(echo '{"comment":"streamed","confirmSeconds":300}' | curl -s --unix-socket "$SOCK" \
	-X POST -H 'Content-Type: application/json' -H 'Transfer-Encoding: chunked' \
	--data-binary @- http://localhost/v1/config/commit)
G=$(echo "$OUT" | sed -n 's/.*"generation":\([0-9]*\).*/\1/p')
[ -n "$G" ] && pass "the streamed commit applied (generation $G)" || fail "streamed commit failed: $OUT"
[ "$(armedgen)" = "$G" ] \
	&& pass "confirmSeconds survived the streamed body: generation $G is protected" \
	|| fail "THE COMMIT APPLIED WITH NO AUTO-ROLLBACK (armed='$(armedgen)', want $G) -- the operator asked for a safety net and has none"

api "$SOCK" -X POST -H "If-Match: \"$G\"" http://localhost/v1/config/commit/confirm >/dev/null
[ -z "$(armedgen)" ] && pass "and it can be confirmed by name" || fail "the streamed commit could not be confirmed"

section "4. teractl binds without being told to"
G=$("$TERACTL" -socket "$SOCK" set routing table main route 10.43.0.0/24 next-hop 10.0.0.10 >/dev/null 2>&1; \
    "$TERACTL" -socket "$SOCK" commit -comment cli -confirm 5m 2>&1)
echo "$G" | grep -q "teractl confirm -generation" \
	&& pass "commit -confirm tells the operator how to confirm THIS commit" \
	|| fail "commit -confirm does not name the commit to confirm: $G"
CLIGEN=$(echo "$G" | sed -n 's/.*teractl confirm -generation \([0-9]*\).*/\1/p')
OUT=$("$TERACTL" -socket "$SOCK" confirm -generation "$CLIGEN" 2>&1)
echo "$OUT" | grep -q "commit confirmed (generation $CLIGEN)" \
	&& pass "teractl confirm -generation $CLIGEN says what it confirmed" \
	|| fail "teractl confirm did not name what it confirmed: $OUT"

section "5. A stale CLI confirmation is refused in words an operator can act on"
G1=$(commit_confirmed 10.44.0.0/24)
G2=$(commit_confirmed 10.45.0.0/24)
OUT=$("$TERACTL" -socket "$SOCK" confirm -generation "$G1" 2>&1 || true)
echo "$OUT" | grep -q "not the commit awaiting confirmation" \
	&& pass "confirming the wrong generation explains what would have happened" \
	|| fail "the CLI's refusal is not actionable: $OUT"
[ "$(armedgen)" = "$G2" ] && pass "the newer commit is still protected" \
	|| fail "the refused CLI confirmation cancelled the pending timer anyway"

section "6. The router is still healthy"
status | grep -q generation && pass "the daemon is still serving" || fail "the daemon stopped answering"

finish
