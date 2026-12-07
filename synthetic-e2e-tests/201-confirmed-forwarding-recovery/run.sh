#!/usr/bin/env bash
# 201 — commit-confirmed as a data-plane dead-man's switch. Scenario 27 proved the config reverts;
# this proves FORWARDING recovers. An operator pushes an ingress ACL that (accidentally) blocks the
# very transit it was meant to protect, using `commit -confirm`. The data path goes dark - and because
# no `confirm` arrives, the auto-rollback restores forwarding on its own. The second half proves the
# other direction: a `confirm`ed version of the same cut STAYS cut (the switch does not fire once armed),
# so the operator must consciously repair it. This is the property that makes remote changes survivable.
#
#   hostA 10.0.0.10 ─ e201a teraplane e201b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e201
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology (base config, state dir enabled for the rollback ring)"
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
acl {
    filter lockout {
        term drop-all { source 0.0.0.0/0; action deny; }
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
expect_ping "baseline: hostA -> hostB forwards" $T-a 10.9.0.10

section "A. a commit-confirmed change cuts the data path, then heals itself"
# NOTE: the confirm window must comfortably outlast the blocked-path check below. expect_noping
# retries 5x (~15s when blocked), which would outlive a short window and race the auto-rollback, so
# we use a fast single-shot check here and a 12s window.
rc "$SOCK" set interfaces ${T}a ingress-acl lockout >/dev/null 2>&1
expect_ok "commit -confirm 12s arms the risky ACL" rc "$SOCK" commit -confirm 12s
expect_show "status shows the pending auto-rollback" "$SOCK" "CONFIRM PENDING|confirm|rollback" -- status
blk=1; for k in 1 2 3; do innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1 && blk=0; done
[ "$blk" = 1 ] && pass "the data path is DOWN while the change is live (operator locked out)" || fail "the lockout did not take effect during the pending window"
info "no confirm sent - waiting out the auto-rollback window ..."
# POSITIVE wait: something is expected to HAPPEN (the dead-man's switch fires),
# so poll for it. A fixed sleep here has to be the window plus a margin big
# enough for the slowest box we ever run on, which makes every healthy run pay
# the worst case and still flakes when the box is slower than the margin.
# Match how `show config` RENDERS an applied filter list -- "ingress-acl
# [ lockout ];" -- not how it is typed on the `set` command line. Grepping the
# flat "ingress-acl lockout" never matched, so this predicate was true from the
# first poll: the wait returned in ~4ms, the expect_noshow below passed for the
# same wrong reason, and the recovery ping below then raced the still-open
# confirm window. That is what made this scenario fail about half the time
# while the daemon was behaving correctly all along.
_rolled_back() { ! rc "$SOCK" show config 2>/dev/null | grep -qE "ingress-acl.*lockout"; }
wait_for 30 _rolled_back
info "rollback observed after ${WAIT_ELAPSED_MS}ms"
expect_noshow "the lockout ACL was auto-rolled-back" "$SOCK" "ingress-acl.*lockout" -- show config
expect_ping "FORWARDING RECOVERED on its own (dead-man's switch fired)" $T-a 10.9.0.10

section "B. once confirmed, the same cut stays cut (the switch does not fire)"
rc "$SOCK" set interfaces ${T}a ingress-acl lockout >/dev/null 2>&1
expect_ok "commit -confirm 5s" rc "$SOCK" commit -confirm 5s
expect_ok "confirm makes it permanent" rc "$SOCK" confirm
info "waiting past the original deadline ..."
# NEGATIVE wait: this proves something does NOT happen (the switch must not fire
# after a confirm). There is no condition to poll for -- absence is only
# established by letting the window elapse -- so this sleep stays deliberately.
# Do not "optimize" it into a wait_for; that would assert nothing.
sleep 6
expect_noping "the confirmed lockout is still in force (no auto-heal)" $T-a 10.9.0.10

section "C. the operator consciously repairs it"
rc "$SOCK" delete interfaces ${T}a ingress-acl lockout >/dev/null 2>&1
expect_ok "commit the repair" rc "$SOCK" commit
sleep 0.5
expect_ping "forwarding restored by the deliberate fix" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
