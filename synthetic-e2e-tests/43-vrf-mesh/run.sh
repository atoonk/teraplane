#!/usr/bin/env bash
# 43 — a 3-VRF mesh with CHAINED next-table leaks. red reaches green NOT directly but
# by leaking red -> blue -> green (two next-table hops in the lookup, zero forwarding
# hops). The return path chains green -> blue -> red. Meanwhile the leak is specific:
# red still cannot reach blue's own subnet, which has no leak. Proves multi-table
# stitching composes and stays isolated.
#
#   hostR 10.10.0.10 ─ e43r (red)   teraplane
#   dstB  10.20.0.10 ─ e43b (blue)  teraplane     red ->(leak) blue ->(leak) green
#   dstG  10.30.0.10 ─ e43g (green) teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e43
SOCK="$RUNDIR/$T.sock"

section "Topology (three VRFs)"
nsadd $T-hr; nsadd $T-db; nsadd $T-dg
vlink ${T}r $T-hr eth0; vlink ${T}b $T-db eth0; vlink ${T}g $T-dg eth0
innns $T-hr ip addr add 10.10.0.10/24 dev eth0; innns $T-hr ip route add default via 10.10.0.1
innns $T-db ip addr add 10.20.0.10/24 dev eth0; innns $T-db ip route add default via 10.20.0.1
innns $T-dg ip addr add 10.30.0.10/24 dev eth0; innns $T-dg ip route add default via 10.30.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}r { driver afpacket; table red;   address 10.10.0.1/24; }
    ${T}b { driver afpacket; table blue;  address 10.20.0.1/24; }
    ${T}g { driver afpacket; table green; address 10.30.0.1/24; }
}
routing {
    table red {
        route 10.30.0.0/24 { next-table blue; }    # red leaks toward green via blue
    }
    table blue {
        route 10.30.0.0/24 { next-table green; }    # ... blue continues into green
        route 10.10.0.0/24 { next-table red; }      # return leg forwarding toward red
    }
    table green {
        route 10.10.0.0/24 { next-table blue; }    # green's return leaks back via blue
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "chained leak: red reaches green through TWO next-table hops (via blue)"
expect_ping "hostR (red) reaches dstG (green) via red->blue->green" $T-hr 10.30.0.10

section "the show path explains the chained leak"
expect_show "red's route to green leaks via next-table blue"  "$SOCK" "10.30.0.0/24 *next-table blue" -- show routes -table red
# the FIB flattens the red->blue->green chain to its TERMINAL table (green)
expect_show "show route follows the chain to its terminal table green" "$SOCK" "leaked via next-table to green" -- show route 10.30.0.10 -table red
# and the lookup ultimately egresses the green interface
expect_show "the chained lookup resolves out the green port ${T}g" "$SOCK" "dev ${T}g" -- show route 10.30.0.10 -table red

section "isolation: the leak is specific — red still cannot reach blue's own subnet"
expect_noping "hostR (red) cannot reach dstB (blue's 10.20.0.10) — no leak for it" $T-hr 10.20.0.10
expect_noshow "red has no route to 10.20.0.0/24" "$SOCK" "10.20.0.0/24|via 10.20|dev ${T}b" -- show route 10.20.0.10 -table red

section "isolation: green only leaks red's return subnet, nothing toward blue"
# green table has a leak only for 10.10.0.0/24 (red's host); it has no route to blue's
# 10.20.0.0/24, so dstG cannot reach dstB.
expect_noping "dstG (green) cannot reach dstB (blue's 10.20.0.10) — green has no leak for it" $T-dg 10.20.0.10
expect_noshow "green has no route to 10.20.0.0/24" "$SOCK" "10.20.0.0/24|dev ${T}b" -- show route 10.20.0.10 -table green

section "show tables lists all three VRFs"
expect_show "show tables has red"   "$SOCK" "red"   -- show tables
expect_show "show tables has blue"  "$SOCK" "blue"  -- show tables
expect_show "show tables has green" "$SOCK" "green" -- show tables
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
