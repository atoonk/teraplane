#!/usr/bin/env bash
# 578 - session-limits: the load balancer's DNAT session table at its limit,
# with ordinary clients and small limits.
#
#   A) Connections nobody answers fill the table. A real client that arrives
#      at once is refused (drop reason lb-dnat-full); one that arrives a
#      second later takes the place of an unanswered connection.
#   B) A table full of established connections refuses a new one however long
#      it waits, keeps every connection it holds working, and says so in
#      `show session-tables`, in `show counters` and in the log.
#   C) `system session-limits lb-dnat` is raised by a commit that restarts no
#      port: the refused client gets in and the held connections never
#      notice. Lowered below what the table holds, nothing is ended and
#      nothing is admitted.
#   D) The connections are closed and then no packet arrives at all: the
#      table still empties, on the runner's timer.
#   E) A steady stream of short connections, four a second through a table
#      of 8, keeps working: a connection that has closed makes way after a
#      second.
#   F) A client that uses a source port again through a second VIP with the
#      same backend, right after closing, connects at once.
#   G) Openers that the backend answers and that never complete their
#      handshake, three a second into a table of 40, do not lock a real
#      client out: their sessions make way five seconds after the answer.
#
#   client 10.0.9.10 - e578c teraplane e578b - backend 10.0.8.11
#                                             (10.0.8.99 does not exist)
source "$(dirname "$0")/../lib/common.sh"
T=e578
SOCK="$RUNDIR/$T.sock"
DIR="$(cd "$(dirname "$0")" && pwd)"
VIP=10.0.6.100   # a backend that answers
DEAD=10.0.6.101  # a backend that does not exist: its connections stay unanswered
HALF=10.0.6.102  # the live backend, but its answers never reach the client: handshakes stay incomplete
WEB2=10.0.6.103  # the live backend again, through a second VIP
cli() { innns $T-cli python3 "$DIR/sess.py" "$@"; }

# tbl <field> : one number of the lb-dnat table from `show session-tables -json`.
# Prints nothing, and fails, when the command fails, its output is not the
# JSON expected, or the field is not in it: a comparison with the result then
# fails too, whichever way it is written. (conflicts is left out of the JSON
# when it is zero.)
tbl() {
	local out
	out=$(rc "$SOCK" show session-tables -json 2>/dev/null) || return 1
	python3 -c 'import json,sys
t = [t for t in json.loads(sys.argv[1])["tables"] if t["name"] == "lb-dnat"][0]
print(int(t.get("conflicts", 0) if sys.argv[2] == "conflicts" else t[sys.argv[2]]))' "$out" "$1" 2>/dev/null
}
# drops <reason> : that drop counter from `show counters`, 0 when the reason
# is not listed. Prints nothing, and fails, when the command fails or its
# output is not the counters.
drops() {
	local out
	out=$(rc "$SOCK" show counters 2>/dev/null) || return 1
	grep -q '^rx ' <<<"$out" || return 1
	awk -v r="$1" '$1 == "drop" && $2 == r { n = $3 } END { print n + 0 }' <<<"$out"
}
expect_tbl() { # <desc> <field> <op> <value>
	local got; got=$(tbl "$2")
	if [ -n "$got" ] && [ "$got" "$3" "$4" ]; then pass "$1 ($2 = $got)"; else fail "$1 ($2 = '$got', want $3 $4)"; fi
}

section "Topology (routed client, one backend, a VIP whose backend does not exist)"
nsadd $T-cli; nsadd $T-be
vlink ${T}c $T-cli eth0
vlink ${T}b $T-be eth0
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
innns $T-be ip addr add 10.0.8.11/24 dev eth0; innns $T-be ip route add default via 10.0.8.1

cat >"$RUNDIR/teraplane.conf" <<CONF
system {
    hostname $T;
    session-limits { lb-dnat 8; }
}
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
}
routing { table main { } }
loadbalancer {
    vip web  { address $VIP;  protocol tcp; port 80; mode dnat; backend 10.0.8.11; }
    vip dead { address $DEAD; protocol tcp; port 80; mode dnat; backend 10.0.8.99; }
    vip half { address $HALF; protocol tcp; port 80; mode dnat; backend 10.0.8.11; }
    vip web2 { address $WEB2; protocol tcp; port 80; mode dnat; backend 10.0.8.11; }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
PID0=$LASTPID
innns $T-be python3 "$DIR/sess.py" server 10.0.8.11 80 be1 >/dev/null 2>&1 &
_PIDS+=("$!")
wait_for 5 bash -c "[ -n \"\$(ip netns exec $T-be ss -Hltn 'sport = :80')\" ]"
innns $T-be ping -c1 -W1 10.0.8.1 >/dev/null 2>&1
# What comes back from the HALF VIP is dropped before the client's stack sees
# it: the backend answers, the router sees the answer, the client never
# completes the handshake and never resets it.
innns $T-cli tc qdisc add dev eth0 clsact
innns $T-cli tc filter add dev eth0 ingress protocol ip flower src_ip $HALF action drop
# setlimit <n> : commit a new lb-dnat limit.
setlimit() {
	rc "$SOCK" set system session-limits lb-dnat "$1" >/dev/null 2>&1
	rc "$SOCK" commit >/dev/null 2>&1 && [ "$(tbl limit)" = "$1" ]
}

section "The table as configured"
out=$(rc "$SOCK" show session-tables 2>&1)
printf '%s\n' "$out" | sed 's/^/    /'
if grep -qE '^lb-dnat +[0-9]+ +8 ' <<<"$out"; then pass "show session-tables: lb-dnat with the configured limit of 8"; else fail "show session-tables does not show lb-dnat with limit 8"; fi
if grep -qE '^endpoint-policy +- +1048576 ' <<<"$out"; then pass "show session-tables: endpoint-policy absent, with the default limit"; else fail "show session-tables does not show endpoint-policy absent with the default limit"; fi
got=$(cli probe $VIP 80 2)
[ "$got" = be1 ] && pass "a client reaches the backend through the VIP" || fail "client -> VIP: got '$got'"
expect_tbl "that connection is one session" active -eq 1

section "A) unanswered connections fill the table, and make way after a second"
# The probe above has closed: its session is that of a finished connection,
# and after a second it makes way. Eight unanswered connections to the dead
# VIP then hold the whole table, all younger than a second.
sleep 1.2
full0=$(drops lb-dnat-full)
got=$(cli squat $DEAD 80 8 $VIP 80)
info "squat: $got"
case "$got" in
	"early=FAIL late=be1") pass "at once: refused; a second later: admitted in an unanswered connection's place" ;;
	*) fail "want early=FAIL late=be1, got '$got'" ;;
esac
full1=$(drops lb-dnat-full)
[ "$full1" -gt "$full0" ] && pass "the refused client was dropped as lb-dnat-full ($full0 -> $full1)" || fail "drop lb-dnat-full did not move ($full0 -> $full1)"
expect_tbl "the table stayed at its limit" active -eq 8
expect_tbl "the finished connection made way first" evictedFinished -ge 1
expect_tbl "an unanswered connection was evicted" evictedUnanswered -ge 1
expect_tbl "the refusal was counted" refused -ge 1
conf=$(drops lb-dnat-conflict)
[ -n "$conf" ] && [ "$conf" -eq 0 ] && [ "$(tbl conflicts)" = 0 ] && pass "no mapping conflict" || fail "mapping conflicts: drop counter '$conf', table '$(tbl conflicts)', want 0 and 0"

section "B) a table full of established connections refuses, and keeps what it holds"
# Eight held connections take the places of what is there: seven unanswered
# sessions and one finished connection, all more than a second old by now.
sleep 1.2
coproc HOLD { ip netns exec $T-cli python3 "$DIR/sess.py" hold $VIP 80 8; }
read -r -t 20 line <&"${HOLD[0]}"
[ "$line" = "held 8" ] && pass "eight clients connect, each in the place of a session that makes way" || fail "hold: '$line', want 'held 8'"
expect_tbl "the table is full" active -eq 8
expect_tbl "nothing in it is unanswered" unanswered -eq 0
expect_tbl "nothing in it is half-open" halfOpen -eq 0
expect_tbl "nothing in it is finished" finished -eq 0
full1=$(drops lb-dnat-full)
got=$(cli probe $VIP 80 6.5)
[ "$got" = FAIL ] && pass "a new client is refused, also after waiting past every grace period" || fail "a new client got '$got' from a table full of established connections"
full2=$(drops lb-dnat-full)
[ "$full2" -gt "$full1" ] && pass "dropped as lb-dnat-full ($full1 -> $full2)" || fail "drop lb-dnat-full did not move ($full1 -> $full2)"
echo ping >&"${HOLD[1]}"; read -r -t 20 line <&"${HOLD[0]}"
[ "$line" = "alive 8" ] && pass "the eight held connections still work" || fail "held connections: '$line', want 'alive 8'"
ev=$(tbl evicted)
out=$(rc "$SOCK" show session-tables 2>&1)
printf '%s\n' "$out" | sed 's/^/    /'
# TABLE ACTIVE LIMIT HIGH-WATER UNANSWERED HALF-OPEN FINISHED DATAGRAMS EVICTED REFUSED
if grep -qE '^lb-dnat +8 +8 +8 +0 +0 +0 +0 ' <<<"$out"; then pass "show session-tables: ACTIVE 8, LIMIT 8, HIGH-WATER 8, nothing unanswered, half-open, finished or of datagrams"; else fail "show session-tables does not read 8 / 8 / 8 / 0 / 0 / 0 / 0 for lb-dnat"; fi
if grep -q 'packets of new connections refused' <<<"$out"; then pass "and says that it refused"; else fail "show session-tables does not say that the table refused"; fi
logged() { grep -q "$1" "$LASTLOG"; }
if wait_for 5 logged 'WARN lb-dnat session table full, refusing new connections'; then
	pass "the log has the warning: $(grep -m1 'session table full' "$LASTLOG" | sed 's/^[0-9/]* [0-9:]* //')"
else
	fail "the log has no warning that the table is full"
fi
if grep 'session table full' "$LASTLOG" | grep -q 'setting="system session-limits lb-dnat"'; then pass "and names the setting"; else fail "the warning does not name the setting"; fi

section "C) the limit is raised live, and lowered without ending anything"
rc "$SOCK" set system session-limits lb-dnat 16 >/dev/null 2>&1
plan=$(rc "$SOCK" show diff 2>&1)
printf '%s\n' "$plan" | sed 's/^/    /'
if grep -q 'system session-limits  lb-dnat 8, endpoint-policy 1048576 -> lb-dnat 16, endpoint-policy 1048576' <<<"$plan"; then pass "the plan shows the limit going from 8 to 16"; else fail "the plan does not show the session-limits change"; fi
if grep -qi 'restart' <<<"$plan"; then fail "the plan names a restart"; else pass "the plan names no port restart"; fi
out=$(rc "$SOCK" commit 2>&1); rcode=$?
[ $rcode -eq 0 ] && pass "commit" || fail "commit failed: $out"
kill -0 "$PID0" 2>/dev/null && pass "the daemon kept running" || fail "the daemon is gone"
expect_tbl "the table has the new limit" limit -eq 16
got=$(cli probe $VIP 80 2)
[ "$got" = be1 ] && pass "the client that was refused is admitted" || fail "after raising the limit a new client got '$got'"
echo ping >&"${HOLD[1]}"; read -r -t 20 line <&"${HOLD[0]}"
[ "$line" = "alive 8" ] && pass "the held connections went on through the commit" || fail "held connections after the commit: '$line'"
[ -n "$ev" ] && [ "$(tbl evicted)" = "$ev" ] && pass "nothing was evicted for it" || fail "evicted moved from '$ev' to '$(tbl evicted)'"

rc "$SOCK" set system session-limits lb-dnat 4 >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) || fail "commit of the lower limit failed: $out"
expect_tbl "lowered to 4: the table keeps its nine sessions" active -eq 9
if wait_for 5 logged 'lb-dnat session limit lowered below what the table holds'; then pass "the log says the limit is below what the table holds"; else fail "no log line for a limit lowered below occupancy"; fi
got=$(cli probe $VIP 80 2)
[ "$got" = FAIL ] && pass "over its limit the table admits nobody" || fail "a table over its limit admitted a client ('$got')"
echo ping >&"${HOLD[1]}"; read -r -t 20 line <&"${HOLD[0]}"
[ "$line" = "alive 8" ] && pass "no held connection was ended by lowering the limit" || fail "held connections after lowering: '$line'"
out=$(rc "$SOCK" show session-tables 2>&1)
printf '%s\n' "$out" | sed 's/^/    /'
if grep -q 'lb-dnat holds 9 sessions, over its limit of 4' <<<"$out"; then pass "show session-tables says the table is over its limit"; else fail "show session-tables does not say the table is over its limit"; fi
rc "$SOCK" delete system session-limits >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) || fail "commit of the deleted block failed: $out"
expect_tbl "the block deleted: the default limit" limit -eq 1048576
kill -0 "$PID0" 2>/dev/null && pass "three limit changes, one daemon, no restart" || fail "the daemon is gone"

section "D) an idle table still expires"
echo close >&"${HOLD[1]}"
wait "$HOLD_PID" 2>/dev/null
exp0=$(tbl expired)
# The capture below proves a negative, so first it is shown to see a packet
# when there is one: the same filter, one connection.
CTL="$RUNDIR/control.pcap"
capture $T-cli eth0 "host $VIP or host $DEAD" "$CTL"
cli probe $VIP 80 2 >/dev/null
stop_capture
if n=$(tcpdump -n -r "$CTL" 2>/dev/null | wc -l) && [ "$n" -gt 0 ]; then pass "the capture filter sees a connection to the VIP ($n packets)"; else fail "the capture filter saw nothing of a connection to the VIP"; fi
info "$(tbl active) sessions, all closed; no packet from here on. Their idle limit is 120 s."
# Everything the client sends to either VIP while the table is left to itself.
IDLE="$RUNDIR/idle.pcap"
capture $T-cli eth0 "host $VIP or host $DEAD" "$IDLE"
idle_empty() { [ "$(tbl active)" = 0 ]; }
if wait_for 200 idle_empty; then
	pass "the table emptied, after $((WAIT_ELAPSED_MS / 1000)) s"
else
	fail "after 200 s the table still holds '$(tbl active)' sessions"
fi
stop_capture
if sent=$(tcpdump -n -r "$IDLE" 2>/dev/null | wc -l) && [ -s "$IDLE" ]; then
	[ "$sent" -eq 0 ] && pass "and the client sent nothing to the VIPs in that time: no packet did the expiring" \
		|| fail "the client sent $sent packets to the VIPs while the table was meant to be idle"
else
	fail "the capture of the idle time could not be read"
fi
exp1=$(tbl expired)
[ -n "$exp0" ] && [ -n "$exp1" ] && [ "$exp1" -gt "$exp0" ] && pass "counted as expired ($exp0 -> $exp1)" || fail "expired did not move ('$exp0' -> '$exp1')"
got=$(cli probe $VIP 80 2)
[ "$got" = be1 ] && pass "and the VIP still serves" || fail "after the expiry a client got '$got'"

section "E) a steady stream of short connections through a small limit keeps working"
setlimit 8 && pass "limit 8" || fail "the limit of 8 was not set"
fin0=$(tbl evictedFinished); ref0=$(tbl refused)
got=$(cli stream $VIP 80 40 4 0.4)
info "forty connections, four a second: $got"
[ "$got" = "ok=40/40" ] && pass "all forty connections through a table of 8 got through at once" || fail "the stream: '$got', want ok=40/40"
fin1=$(tbl evictedFinished); ref1=$(tbl refused)
[ -n "$fin0" ] && [ -n "$fin1" ] && [ "$((fin1 - fin0))" -ge 25 ] && pass "connections that had closed made way ($((fin1 - fin0)) of them)" || fail "evictedFinished went from '$fin0' to '$fin1', want at least 25 more"
[ -n "$ref0" ] && [ "$ref1" = "$ref0" ] && pass "and nothing was refused" || fail "refused went from '$ref0' to '$ref1'"

section "F) a source port used again through a second VIP, right after closing"
conf0=$(tbl conflicts); rep0=$(tbl replaced)
got=$(cli reuse $VIP $WEB2 80 45123)
info "reuse: $got"
[ "$got" = "first=be1 second=be1" ] && pass "the same client port connects through the second VIP at once" || fail "want first=be1 second=be1, got '$got'"
[ -n "$conf0" ] && [ "$(tbl conflicts)" = "$conf0" ] && pass "no mapping conflict was counted" || fail "conflicts went from '$conf0' to '$(tbl conflicts)'"
rep1=$(tbl replaced)
[ -n "$rep0" ] && [ -n "$rep1" ] && [ "$rep1" -gt "$rep0" ] && pass "the closed connection's mapping was replaced ($rep0 -> $rep1)" || fail "replaced did not move ('$rep0' -> '$rep1')"

section "G) openers that are answered and never complete do not lock a real client out"
setlimit 40 && pass "limit 40" || fail "the limit of 40 was not set"
ho0=$(tbl evictedHalfOpen)
# Three openers a second for fourteen seconds, 42 in all, more than the
# table holds: the backend answers each, the answer never reaches the client.
# Fifteen of their sessions are less than five seconds from their answer at
# any time, and as many again are those of openers that sent their SYN once
# more after their first session had made way; the rest of the table is the
# real client's.
innns $T-cli python3 "$DIR/sess.py" openers $HALF 80 3 14 >/dev/null 2>&1 &
OPENERS=$!; _PIDS+=("$OPENERS")
sleep 1
expect_tbl "the openers' sessions are answered and incomplete" halfOpen -ge 2
got=$(cli stream $VIP 80 30 2 0.4)
info "the real client beside them: $got"
[ "$got" = "ok=30/30" ] && pass "every one of 30 connections of a real client, two a second, got through at once" || fail "the real client: '$got', want ok=30/30"
wait "$OPENERS" 2>/dev/null
ho1=$(tbl evictedHalfOpen)
[ -n "$ho0" ] && [ -n "$ho1" ] && [ "$ho1" -gt "$ho0" ] && pass "incomplete handshakes made way for it ($ho0 -> $ho1)" || fail "no incomplete handshake was evicted ('$ho0' -> '$ho1')"
got=$(cli probe $VIP 80 0.4)
[ "$got" = be1 ] && pass "and there is no refusal period afterwards" || fail "after the openers stopped a client got '$got'"

if out=$(rc "$SOCK" show counters 2>/dev/null) && grep -q '^rx ' <<<"$out"; then
	if grep -qiE "panic.*[1-9]" <<<"$out"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed: the panics counter could not be read"
fi

finish
