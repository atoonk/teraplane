#!/usr/bin/env bash
# 169 — configuration is order-independent. Two configs that list the same interfaces, routes, and
# top-level blocks in a DIFFERENT order describe the same router: teraplane parses them into the same
# model and renders the same canonical config, and forwards identically. (Order still matters WITHIN
# an ACL filter's terms - first match wins - so this reorders only the order-independent things:
# top-level blocks, interfaces, and routes.) This pins that the config is declarative, not
# positional, so operators can organize a config file however they like.
#
#   hostA 10.0.0.10 ─ e169a teraplane e169b ─ hostB 10.1.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e169
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.1.0.10/24 dev eth0; innns $T-b ip route add default via 10.1.0.1

# --- config A: natural order (interfaces, then routing; a before b; route .20 before .30) ---
cat >"$RUNDIR/a.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.1.0.10; }
        route 10.30.0.0/24 { next-hop 10.1.0.10; }
    }
}
EOF
# --- config B: SAME content, different order (routing first; b before a; route .30 before .20) ---
cat >"$RUNDIR/b.conf" <<EOF
routing {
    table main {
        route 10.30.0.0/24 { next-hop 10.1.0.10; }
        route 10.20.0.0/24 { next-hop 10.1.0.10; }
    }
}
interfaces {
    ${T}b { driver afpacket; address 10.1.0.1/24; }
    ${T}a { driver afpacket; address 10.0.0.1/24; }
}
system {
    hostname $T;
}
EOF

section "boot config A: capture the rendered config, confirm forwarding"
start_teraplane "$RUNDIR/a.conf" "$SOCK" || { fail "config A did not boot"; finish; exit 1; }
PID=${_PIDS[-1]}
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "config A forwards hostA -> hostB" $T-a 10.1.0.10
rc "$SOCK" show config 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' >"$RUNDIR/rendA.txt"
[ -s "$RUNDIR/rendA.txt" ] && pass "captured config A's rendered output" || fail "show config A was empty"

section "boot config B (reordered): capture its rendered config, confirm forwarding"
kill -9 "$PID" 2>/dev/null; for i in $(seq 1 30); do [ -S "$SOCK" ] && kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done; rm -f "$SOCK"
start_teraplane "$RUNDIR/b.conf" "$SOCK" || { fail "config B did not boot"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "config B forwards hostA -> hostB identically" $T-a 10.1.0.10
rc "$SOCK" show config 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' >"$RUNDIR/rendB.txt"

section "the two reordered configs render to the SAME canonical config"
if diff -q "$RUNDIR/rendA.txt" "$RUNDIR/rendB.txt" >/dev/null 2>&1; then
	pass "config A and config B produced byte-identical rendered config (order-independent)"
else
	info "diff:"; diff "$RUNDIR/rendA.txt" "$RUNDIR/rendB.txt" | head -20 | sed 's/^/    /'
	fail "the reordered configs rendered differently"
fi
# and the effective route set is the same regardless of input order
expect_show "both routes are present regardless of input order" "$SOCK" "10.20.0.0/24" -- show routes
expect_show "the other route too"                               "$SOCK" "10.30.0.0/24" -- show routes

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
