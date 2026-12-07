#!/usr/bin/env bash
# 208 — candidate/running isolation. Edits to the candidate must NOT touch the running dataplane until
# `commit`. An operator stages a lockout ACL, sees it in the candidate and the diff, but forwarding keeps
# working; `discard` throws the staging away cleanly; a fresh stage + `commit` then applies atomically.
# This pins the two-stage config model: nothing an operator types takes effect until they commit.
#
#   hostA 10.0.0.10 ─ e208a teraplane e208b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e208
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
acl {
    filter lockout { term drop-all { source 0.0.0.0/0; action deny; } }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "baseline: hostA -> hostB forwards" $T-a 10.9.0.10

section "stage a lockout ACL in the candidate (do NOT commit)"
rc "$SOCK" set interfaces ${T}a ingress-acl lockout >/dev/null 2>&1
expect_show   "the candidate shows the staged binding"    "$SOCK" "ingress-acl" -- show candidate
expect_show   "the diff shows the pending change"         "$SOCK" "1 to change|attachments|acl" -- show diff
expect_noshow "the RUNNING config does NOT have it yet"   "$SOCK" "ingress-acl" -- show config
sleep 0.5
expect_ping   "forwarding is UNAFFECTED by the uncommitted candidate" $T-a 10.9.0.10

section "discard throws the candidate away cleanly"
expect_ok     "discard" rc "$SOCK" discard
expect_noshow "the candidate no longer has the staged change" "$SOCK" "ingress-acl" -- show candidate
sleep 0.5
expect_ping   "forwarding still works after discard" $T-a 10.9.0.10

section "a fresh stage + commit applies atomically"
rc "$SOCK" set interfaces ${T}a ingress-acl lockout >/dev/null 2>&1
expect_ok     "commit" rc "$SOCK" commit
expect_show   "the running config now has the binding" "$SOCK" "ingress-acl" -- show config
sleep 1.0
expect_noping "forwarding is now blocked (the committed lockout is live)" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
