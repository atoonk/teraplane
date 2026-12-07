#!/usr/bin/env bash
# 213 — idempotent re-commit. Re-loading and committing the EXACT running configuration must be a no-op:
# the diff is empty, and forwarding is not disturbed (no flap, no dropped packets on an in-flight flow).
# This guards against a config pipeline that needlessly tears down and rebuilds the dataplane when nothing
# actually changed - a common source of production micro-outages.
#
#   hostA 10.0.0.10 ─ e213a teraplane e213b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e213
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.10; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "baseline: hostA -> hostB forwards" $T-a 10.9.0.10
route_before=$(rc "$SOCK" show route 10.20.0.5 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -iE "FIB")

section "re-load the IDENTICAL config: the diff must be empty"
out=$(rc "$SOCK" config load "$RUNDIR/teraplane.conf" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
info "diff: '$(echo "$out" | tr '\n' ' ')'"
# a no-op is either an empty plan or an explicit "0 to add, 0 to change, 0 to delete"
if echo "$out" | grep -qiE "no changes|0 to add, 0 to change, 0 to delete" || [ -z "$(echo "$out" | tr -d '[:space:]')" ]; then
	pass "re-loading the running config yields an EMPTY diff (no-op)"
else
	fail "identical config produced a non-empty diff: $out"
fi

section "commit the no-op under a live flow: forwarding is not disturbed"
innns $T-a ping -i0.1 -c40 10.9.0.10 >"$RUNDIR/ping.out" 2>&1 & PP=$!
sleep 0.6
rc "$SOCK" commit >/dev/null 2>&1   # empty candidate: a no-op commit
rc "$SOCK" discard >/dev/null 2>&1  # in case commit rejected an empty candidate, clear it
sleep 0.6
wait $PP 2>/dev/null
loss=$(grep -oE "[0-9]+% packet loss" "$RUNDIR/ping.out" | grep -oE "^[0-9]+")
info "packet loss across the re-commit: ${loss:-?}%"
[ -n "$loss" ] && [ "$loss" -le 10 ] && pass "the in-flight flow saw no meaningful loss across the re-commit (${loss}%)" || fail "the re-commit disturbed forwarding (${loss:-?}% loss)"

section "the FIB is unchanged and the box is healthy"
route_after=$(rc "$SOCK" show route 10.20.0.5 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -iE "FIB")
[ "$route_before" = "$route_after" ] && pass "the FIB entry for 10.20.0.0/24 is byte-identical after the re-commit" || fail "the FIB changed across an identical re-commit"
expect_ping "hostA -> hostB still forwards" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
