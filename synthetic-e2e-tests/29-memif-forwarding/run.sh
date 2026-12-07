#!/usr/bin/env bash
# 29 — memif (VPP-compatible shared-memory) interface, rootless. teraplane owns a
# memif MASTER; the built-in traffic generator attaches as a memif SLAVE and
# pushes frames across shared memory into the daemon. Validates: the daemon boots
# with a memif interface, the master<->slave handshake, that frames are received
# over shared memory (RX counter climbs), and the phase constraints (memif is
# master-only; beside another driver it takes part in the queue plan as one
# shared ring pair -- TestMultiIfaceMemifSharedTX drives that shape).
#
# NOTE: teraplane is master-only and this lab is rootless, so a memif->netns-host
# forwarding path is not expressible here; this exercises the memif datapath
# (slave -> master delivery) directly.
source "$(dirname "$0")/../lib/common.sh"
T=e29
SOCK="$RUNDIR/$T.sock"
MSOCK="$RUNDIR/m0.sock"
MMAC=02:29:00:00:00:01

section "teraplane boots with a memif master interface"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    m0 { driver memif; memif { socket $MSOCK; id 0; role master; mode ethernet; ring-size 1024; } mac $MMAC; address 10.2.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_show "show interfaces lists m0 (driver memif)"   "$SOCK" "m0 .*memif" -- show interfaces
expect_show "m0 has no peer before a slave connects"    "$SOCK" "no-peer|down" -- show interfaces
[ -S "$MSOCK" ] && pass "the memif master created its listen socket" || fail "no memif socket created"

section "A memif SLAVE (traffic generator) attaches and pushes frames"
rxpkts() { rc "$SOCK" show interfaces 2>/dev/null | awk '/^m0 /{print $(NF-4)}'; }
RX0=$(rxpkts)
# teractl's traffic generator connects to the master as a slave and sends UDP
"$TERACTL" traffic gen m0 -backend memif -socket "$MSOCK" -id 0 \
	-dst-mac "$MMAC" -dst-ip 10.2.0.9 -src-ip 10.2.0.100 -dport 4000 \
	-pps 2000 -duration 3s >"$RUNDIR/gen.log" 2>&1
GENRC=$?
[ "$GENRC" = 0 ] && pass "the memif slave handshake + send completed cleanly" || fail "traffic gen over memif failed (rc=$GENRC)"
grep -qiE "sent [0-9]+ packets" "$RUNDIR/gen.log" && pass "the generator reported frames sent over memif" || fail "generator sent nothing"
RX1=$(rxpkts)
info "m0 RX-PKTS: $RX0 -> $RX1"
[ "${RX1:-0}" -gt "${RX0:-0}" ] && pass "teraplane received the frames over shared memory (RX $RX0 -> $RX1)" || fail "no memif RX registered ($RX0 -> $RX1)"

section "Phase constraints are enforced (negative tests)"
cat >"$RUNDIR/slave.conf" <<EOF
system { hostname $T; }
interfaces { mx { driver memif; memif { socket /tmp/x.sock; id 0; role slave; mode ethernet; } mac 02:29:00:00:00:09; address 10.9.0.1/24; } }
routing { table main { } }
EOF
expect_reject_config "memif slave role is rejected (master only)" "$RUNDIR/slave.conf" "master only|role"
cat >"$RUNDIR/mix.conf" <<EOF
system { hostname $T; }
interfaces {
    e0 { driver afpacket; address 10.0.0.1/24; }
    m0 { driver memif; memif { socket /tmp/y.sock; id 0; role master; mode ethernet; } mac 02:29:00:00:00:08; address 10.2.0.1/24; }
}
routing { table main { } }
EOF
# memif is a queue-planner driver: beside another driver it is one shared
# ring pair (the memif-beside-NIC shape). Rootless, so the boot can only get
# as far as opening e0; what matters is that validation let it through.
MIXOUT=$("$TERAPLANE" -config "$RUNDIR/mix.conf" -socket "$RUNDIR/mix.sock" -state-dir "" -log-level error 2>&1)
if echo "$MIXOUT" | grep -qiE "cannot be combined|one driver"; then
	fail "memif beside afpacket refused by validation: $(echo "$MIXOUT" | tail -1)"
elif echo "$MIXOUT" | grep -qiE "no such (network )?interface e0"; then
	pass "memif beside afpacket passes validation (boot stopped only at the absent e0 device)"
else
	fail "memif beside afpacket: unexpected outcome: $(echo "$MIXOUT" | tail -1)"
fi
cat >"$RUNDIR/nomac.conf" <<EOF
system { hostname $T; }
interfaces { m0 { driver memif; memif { socket /tmp/z.sock; id 0; role master; mode ethernet; } address 10.2.0.1/24; } }
routing { table main { } }
EOF
expect_reject_config "memif requires a mac (no kernel netdev)" "$RUNDIR/nomac.conf" "requires a mac|mac"

section "Observability"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
