#!/usr/bin/env bash
# 02 — routing correctness: longest-prefix-match selection, ECMP multipath, VRF
# isolation, and a one-way next-table leak. Two VRFs (red, blue) each with a host
# and a destination; the FIB isolates them, a next-table route stitches a
# specific leak, and show route proves LPM/ECMP selection.
#
#   hostR 10.10.0.10 ─ e02r  (red)  teraplane  e02rd (red)  ─ redDst  10.20.0.10
#   hostB 10.40.0.10 ─ e02b  (blue) teraplane  e02bd (blue) ─ blueDst 10.30.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e02
SOCK="$RUNDIR/$T.sock"

section "Topology (two VRFs, host + destination each)"
nsadd $T-hr; nsadd $T-rd; nsadd $T-hb; nsadd $T-bd
vlink ${T}r  $T-hr eth0
vlink ${T}rd $T-rd eth0
vlink ${T}b  $T-hb eth0
vlink ${T}bd $T-bd eth0
innns $T-hr ip addr add 10.10.0.10/24 dev eth0; innns $T-hr ip route add default via 10.10.0.1
innns $T-rd ip addr add 10.20.0.10/24 dev eth0; innns $T-rd ip route add default via 10.20.0.1
innns $T-hb ip addr add 10.40.0.10/24 dev eth0; innns $T-hb ip route add default via 10.40.0.1
innns $T-bd ip addr add 10.30.0.10/24 dev eth0; innns $T-bd ip route add default via 10.30.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}r  { driver afpacket; table red;  address 10.10.0.1/24; }
    ${T}rd { driver afpacket; table red;  address 10.20.0.1/24; }
    ${T}b  { driver afpacket; table blue; address 10.40.0.1/24; }
    ${T}bd { driver afpacket; table blue; address 10.30.0.1/24; }
}
routing {
    table red {
        # one-way leak: red can reach blue's blueDst subnet ...
        route 10.30.0.0/24 { next-table blue; }
        # LPM demo: a /24 more specific than a covering /16, different next-hops
        route 10.99.0.0/16 { next-hop 10.20.0.10; }
        route 10.99.5.0/24 { next-hop 10.20.0.11; }
        # ECMP demo: two equal-cost next-hops
        route 10.88.0.0/24 { next-hop 10.20.0.10; next-hop 10.20.0.11; }
    }
    table blue {
        # ... and blue can route the return path back to red's host subnet only
        route 10.10.0.0/24 { next-table red; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Reachability within each VRF"
expect_ping "red: hostR -> redDst"   $T-hr 10.20.0.10
expect_ping "blue: hostB -> blueDst" $T-hb 10.30.0.10

section "VRF isolation (no cross-VRF route without a leak)"
expect_noping "red hostR cannot reach blue's host subnet 10.40.0.10" $T-hr 10.40.0.10
expect_noping "blue hostB cannot reach red's dest subnet 10.20.0.10" $T-hb 10.20.0.10
expect_noshow "red has no route to 10.40.0.0/24" "$SOCK" "10.40.0.0|via 10.40" -- show route 10.40.0.10 -table red

section "One-way next-table leak (red -> blue, with a matched return leak)"
expect_ping "red hostR reaches blueDst via next-table leak" $T-hr 10.30.0.10
expect_show "show routes -table red lists the next-table leak" "$SOCK" "10.30.0.0/24 *next-table blue" -- show routes -table red
# show route must FOLLOW the leak into blue and explain the real egress + the
# leak annotation (regression: it used to print a bogus interface/port here).
expect_show "show route explains the leak into table blue" "$SOCK" "leaked via next-table to blue" -- show route 10.30.0.10 -table red
expect_show "and resolves out the blue interface ${T}bd"   "$SOCK" "dev ${T}bd" -- show route 10.30.0.10 -table red
# the leak is specific: blue was given ONLY red's host subnet, not redDst's
expect_noping "leak is one-way/specific: blue hostB still cannot reach redDst" $T-hb 10.20.0.10

section "Longest-prefix-match: the more specific route wins"
expect_show "10.99.5.7 selects the /24 (specific)"  "$SOCK" "10.99.5.0/24"  -- show route 10.99.5.7 -table red
expect_show "10.99.1.1 selects the /16 (covering)"  "$SOCK" "10.99.0.0/16"  -- show route 10.99.1.1 -table red
expect_noshow "10.99.5.7 does NOT pick the /16"     "$SOCK" "10.99.0.0/16"  -- show route 10.99.5.7 -table red

section "ECMP: the route carries two equal-cost next-hops"
expect_show "10.88.0.0/24 lists both next-hops as ecmp" "$SOCK" "10.88.0.0/24 *10.20.0.10, 10.20.0.11 .ecmp." -- show routes -table red
expect_show "a lookup in 10.88.0.0/24 resolves to one path" "$SOCK" "via 10.20.0.1[01]" -- show route 10.88.0.5 -table red

section "show tables lists both VRFs"
expect_show "show tables has red"  "$SOCK" "red"  -- show tables
expect_show "show tables has blue" "$SOCK" "blue" -- show tables

finish
