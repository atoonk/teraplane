#!/usr/bin/env bash
# 458 - one state directory, one daemon.
#
# Two daemons pointed at one -state-dir shared one rollback ring, silently:
# `show commits` on either listed both routers' commits as its own, `rollback 0`
# on router A staged router B's config (B's port, B's addresses: on a real box,
# B's NIC), and each daemon's pruning evicted the other's history. Found on the
# release walk, where two how-tos told readers to start several daemons and
# both let them share the default /var/lib/teraplane.
#
# Contract: the second daemon refuses to start, names the holder, and has not
# touched its ports when it exits; a restart (old one killed, new one launched
# at once) still works.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-90}"
source "$(dirname "$0")/../lib/common.sh"
T=e458
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-b ip addr add 10.58.2.10/24 dev eth0

mk() { # <name> <iface> <addr>
	cat >"$RUNDIR/$1.conf" <<EOF
system { hostname $1; }
interfaces { $2 { driver afpacket; address $3; } }
routing { table main { } }
EOF
}
mk ra ${T}a 10.58.1.1/24
mk rb ${T}b 10.58.2.1/24

start_teraplane "$RUNDIR/ra.conf" "$RUNDIR/a.sock" "$STATE" || { fail "router A did not start"; finish; exit 1; }
APID=$LASTPID
pass "router A holds the state dir"

section "1. a second daemon on the same state dir refuses to start"
OUT=$(timeout 30 "$TERAPLANE" -config "$RUNDIR/rb.conf" -socket "$RUNDIR/b.sock" -state-dir "$STATE" 2>&1)
RC=$?
[ "$RC" != 0 ] && [ "$RC" != 124 ] && pass "router B exited non-zero ($RC)" || fail "router B rc=$RC (124 = it kept running)"
echo "$OUT" | grep -q "in use by another daemon (pid $APID)" \
	&& pass "the error names the holder: pid $APID" || fail "unhelpful error: $(echo "$OUT" | tail -2)"
echo "$OUT" | grep -q "dataplane up" && fail "router B opened its ports before refusing" \
	|| pass "router B never brought its dataplane up"
[ -S "$RUNDIR/b.sock" ] && fail "router B left a socket behind" || pass "no socket left by router B"
ls "$STATE/commits" 2>/dev/null | wc -l | grep -qx 1 \
	&& pass "the ring holds router A's boot snapshot only" || fail "ring: $(ls "$STATE/commits" 2>/dev/null)"

section "2. its own state dir works"
start_teraplane "$RUNDIR/rb.conf" "$RUNDIR/b.sock" "$RUNDIR/$T-state-b" || fail "router B with its own state dir"
expect_ping "router B forwards with its own state dir" $T-b 10.58.2.1

section "3. a restart still gets the lock"
kill "$APID"
start_teraplane "$RUNDIR/ra.conf" "$RUNDIR/a2.sock" "$STATE" \
	&& pass "router A relaunched at once on its state dir" || fail "relaunch refused"
grep -q "in use by another daemon" "$LASTLOG" && fail "relaunch logged a lock refusal" || true

finish
