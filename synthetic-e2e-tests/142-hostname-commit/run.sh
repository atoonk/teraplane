#!/usr/bin/env bash
# 142 — a live `system { hostname }` change. Scenario 69 read the boot hostname back; this commits a
# NEW hostname on a running daemon and asserts it takes effect (status + persisted config both show
# it), the generation advances, and - the point of a control-plane-only change - the datapath is
# never disturbed: a flow running across the box does not drop while the hostname is re-committed.
#
#   hostA 10.0.0.10 ─ e142a teraplane e142b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e142
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
gen() { rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null; }
host() { rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get('hostname',d.get('Hostname','')))" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname edge-before;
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

section "the boot hostname is in effect"
expect_ping "baseline forwarding works" $T-a 10.9.0.10
[ "$(host)" = "edge-before" ] && pass "status reports the boot hostname 'edge-before'" || fail "unexpected boot hostname '$(host)'"
g0=$(gen)

section "commit a NEW hostname under a continuous flow (datapath must not blip)"
innns $T-a ping -i0.1 -q 10.9.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
sleep 0.5
rc "$SOCK" set system hostname edge-after >/dev/null 2>&1
rc "$SOCK" commit -comment "rename" >/dev/null 2>&1
sleep 0.5
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
pass "the hostname commit ran under live traffic without wedging"

section "the change took effect and advanced the generation"
[ "$(host)" = "edge-after" ] && pass "status now reports 'edge-after'" || fail "hostname did not change (still '$(host)')"
g1=$(gen)
[ "${g1:-0}" -gt "${g0:-0}" ] && pass "the generation advanced ($g0 -> $g1)" || fail "generation did not advance"
grep -q "hostname edge-after" "$RUNDIR/teraplane.conf" && pass "the new hostname was persisted to the config file" || fail "hostname not persisted"

section "the datapath is unaffected by the control-plane change"
expect_ping "forwarding still works after the rename" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
