#!/usr/bin/env bash
# 139 — crash recovery. A commit persists the rendered config (atomic temp+fsync+rename) and writes
# a rollback-ring snapshot under the state dir. So if the daemon is hard-killed (kill -9, no graceful
# shutdown) and relaunched against the same config file + state dir, it must come back up with the
# committed state intact - the route added by the last commit is still there, forwarding resumes,
# the rollback ring on disk survived, and a fresh commit still works. This is the durability
# contract the live rollback tests (26/71) never exercised across an actual process death.
#
#   hostA 10.0.0.10 ─ e139a teraplane e139b ─ hostB 10.9.0.2 (owns 10.20.0.0/24)
source "$(dirname "$0")/../lib/common.sh"
T=e139
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
FIRST=${_PIDS[-1]}
info "first daemon pid $FIRST"

section "commit a route, verify it takes effect and is persisted to disk"
rc "$SOCK" set routing table main route 10.20.0.0/24 next-hop 10.9.0.2 >/dev/null 2>&1
rc "$SOCK" commit -comment "add-remote-route" >/dev/null 2>&1
expect_ping "hostA -> 10.20.0.10 works after the commit" $T-a 10.20.0.10
expect_show "the route is in the running config" "$SOCK" "10.20.0.0/24" -- show routes
[ -n "$(ls -A "$STATE/commits" 2>/dev/null)" ] && pass "the rollback ring wrote a snapshot to the state dir" || fail "no ring snapshot on disk"
grep -q "10.20.0.0/24" "$RUNDIR/teraplane.conf" && pass "the committed route was persisted to the config file" || fail "config file was not updated by the commit"

section "HARD-KILL the daemon (kill -9, no graceful shutdown)"
kill -9 "$FIRST" 2>/dev/null
for i in $(seq 1 30); do [ -S "$SOCK" ] && kill -0 "$FIRST" 2>/dev/null || break; sleep 0.1; done
rm -f "$SOCK"
kill -0 "$FIRST" 2>/dev/null && fail "the daemon survived kill -9" || pass "the daemon is dead (hard-killed)"

section "relaunch from the same config + state dir: committed state must be intact"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not restart"; finish; exit 1; }
pass "the daemon came back up after the crash"
expect_show "the committed route survived the crash" "$SOCK" "10.20.0.0/24" -- show routes
expect_ping "forwarding to 10.20.0.10 resumes after the restart" $T-a 10.20.0.10
[ -n "$(ls -A "$STATE/commits" 2>/dev/null)" ] && pass "the rollback ring on disk survived the crash" || fail "ring lost across the restart"

section "the recovered daemon is fully functional (a fresh commit still works)"
rc "$SOCK" set routing table main route 10.21.0.0/24 next-hop 10.9.0.2 >/dev/null 2>&1
rc "$SOCK" commit -comment "post-recovery" >/dev/null 2>&1
expect_show "a new route commits cleanly after recovery" "$SOCK" "10.21.0.0/24" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
