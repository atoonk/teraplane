#!/usr/bin/env bash
# 27 — commit confirmed (a dead-man's switch for risky changes). `commit -confirm
# <d>` applies the candidate but auto-rolls-back after <d> unless a `confirm`
# arrives first. Validates: (A) an unconfirmed commit reverts on its own; (B)
# `confirm` makes it permanent; (C) status surfaces the pending deadline.
source "$(dirname "$0")/../lib/common.sh"
T=e27
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start with a base config (state dir enabled)"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "A. an unconfirmed commit auto-rolls-back"
rc "$SOCK" set routing table main route 10.5.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
expect_ok   "commit -confirm 3s applies the candidate" rc "$SOCK" commit -confirm 3s
expect_show "the route is active while confirmation is pending" "$SOCK" "10.5.0.0/24" -- show config
expect_show "status shows a pending confirm / auto-rollback deadline" "$SOCK" "CONFIRM PENDING|confirm|rollback" -- status
info "waiting out the confirm window (auto-rollback) ..."
sleep 5
expect_noshow "the route was auto-rolled-back (never confirmed)" "$SOCK" "10.5.0.0/24" -- show config
expect_noshow "status no longer shows a pending confirm"         "$SOCK" "CONFIRM PENDING" -- status

section "B. confirm makes a confirmed commit permanent"
rc "$SOCK" set routing table main route 10.6.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
expect_ok   "commit -confirm 4s"      rc "$SOCK" commit -confirm 4s
expect_ok   "confirm within the window" rc "$SOCK" confirm
info "waiting past the original deadline ..."
sleep 6
expect_show "the confirmed route is still present (not rolled back)" "$SOCK" "10.6.0.0/24" -- show config
expect_noshow "no pending confirm remains" "$SOCK" "CONFIRM PENDING" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
