#!/usr/bin/env bash
# 546 - A static default route follows its next-hop's BFD session, against FRR bfdd.
#
#   Teraplane e546a 10.0.0.1/24 -- eth0 10.0.0.2/24 [peer: FRR zebra + bfdd]
#   route 0.0.0.0/0 { next-hop 10.0.0.2; bfd; }
#
# What it holds Teraplane to:
#   - the route is not installed while the session is not Up, and is once it is;
#   - 100% loss on the peer's side (netem) takes the session down within
#     1000 ms (900 ms detection time, and room for the scheduler), diag
#     detection-time-expired, and withdraws the route; `teractl events` says so;
#   - the loss lifted, the session comes Up again and the route is back;
#   - FRR shutting its session down (AdminDown) takes ours down with diag
#     neighbor-signaled-down, counted as no failure, and the route is
#     withdrawn: a static route has no liveness detection of its own, so it
#     takes AdminDown as Down (RFC 5882 section 3.2); `no shutdown` brings it
#     back.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-150}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/bfd.sh"
T=e546
SOCK="$RUNDIR/$T.sock"
NH=10.0.0.2

section "Topology"
nsadd $T-p
vlink ${T}a $T-p eth0
innns $T-p ip addr add $NH/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop $NH; bfd; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" events >"$RUNDIR/events.log" 2>&1 &
_PIDS+=("$!")
# fib_default: 0 the route is there, 1 it is not, 2 the query failed; the
# negative check (fib_no_default) holds only on an answer without it.
fib_default() {
	local o; o=$(rc "$SOCK" show routes 2>/dev/null) || return 2
	# grep reads it all (no -q): an early exit would SIGPIPE sed, a failure under pipefail
	printf '%s\n' "$o" | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^0\.0\.0\.0/0 .*$NH" >/dev/null
}
fib_has_default() { fib_default; }
fib_no_default() { fib_default; [ $? -eq 1 ]; }

section "no peer yet: the session is down and the route is not installed"
expect_eventually "show bfd has the session to $NH on ${T}a" 5 bfd_is "$SOCK" $NH down
[ "$(bfd_field "$SOCK" $NH interface)" = ${T}a ] && pass "its interface is ${T}a" || fail "interface: '$(bfd_field "$SOCK" $NH interface)'"
[ "$(bfd_field "$SOCK" $NH clients)" = "static 0.0.0.0/0" ] && pass "its client is the static default route" || fail "clients: '$(bfd_field "$SOCK" $NH clients)'"
sleep 1
fib_no_default && pass "0.0.0.0/0 is not in the FIB" || fail "0.0.0.0/0 is installed with its session down (or show routes failed)"

section "FRR bfdd comes up: the session comes Up, the route is installed"
frr_bfd_start $T-p /run/frr-$T "bfd
 peer 10.0.0.1 interface eth0
$BFD_TIMERS
 !
!" || { finish; exit 1; }
expect_eventually "session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "FRR sees it up too" 5 frr_peer_is 10.0.0.1 up
expect_eventually "0.0.0.0/0 via $NH is installed" 5 fib_has_default
# FRR announces 300 ms in a Poll as it comes Up; detection follows once a
# plain packet confirms the rate, a few hundred ms on.
expect_eventually "detection time 900 ms (FRR's multiplier 3 x 300 ms)" 3 bfd_detect_is "$SOCK" $NH 900
info "$(rc "$SOCK" show bfd 2>&1 | tail -1)"

section "100% loss on the peer's side: down within ${BFD_BOUND_MS} ms, the route withdrawn"
cut_ms $T-p eth0 bfd_is "$SOCK" $NH down
expect_cut "session down"
[ "$(bfd_field "$SOCK" $NH diag)" = detection-time-expired ] && pass "diag detection-time-expired" || fail "diag: $(bfd_field "$SOCK" $NH diag)"
expect_eventually "0.0.0.0/0 is withdrawn" 2 fib_no_default
expect_eventually "teractl events: ${T}a bfd $NH: up -> down (detection-time-expired)" 3 \
	grep -qF "${T}a bfd $NH: up -> down (detection-time-expired)" "$RUNDIR/events.log"

section "the loss lifted: Up again, the route back"
uncut $T-p eth0
expect_eventually "session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "0.0.0.0/0 via $NH is installed again" 5 fib_has_default
[ "$(bfd_field "$SOCK" $NH downs)" = 1 ] && pass "show bfd counts one down" || fail "downs: $(bfd_field "$SOCK" $NH downs)"

section "FRR shuts its session down (AdminDown): ours goes down, the route is withdrawn"
frr_bfd_conf "bfd" "peer 10.0.0.1 interface eth0" "shutdown"
expect_eventually "session down" 3 bfd_is "$SOCK" $NH down
[ "$(bfd_field "$SOCK" $NH diag)" = neighbor-signaled-down ] && pass "diag neighbor-signaled-down" || fail "diag: $(bfd_field "$SOCK" $NH diag)"
[ "$(bfd_field "$SOCK" $NH remoteState)" = admin-down ] && pass "remote state admin-down" || fail "remote state: $(bfd_field "$SOCK" $NH remoteState)"
expect_eventually "0.0.0.0/0 is withdrawn" 2 fib_no_default
[ "$(bfd_field "$SOCK" $NH downs)" = 2 ] && pass "show bfd counts the down" || fail "downs: $(bfd_field "$SOCK" $NH downs)"
frr_bfd_conf "bfd" "peer 10.0.0.1 interface eth0" "no shutdown"
expect_eventually "FRR's no shutdown: session Up again" 15 bfd_is "$SOCK" $NH up
expect_eventually "and the route is back" 5 fib_has_default

[ "$FAIL" -gt 0 ] && { bfd_dump "$SOCK"; sed 's/^/    event: /' "$RUNDIR/events.log" | tail -10; }
frr_stop
finish
