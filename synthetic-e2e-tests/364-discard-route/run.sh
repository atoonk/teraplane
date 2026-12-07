#!/usr/bin/env bash
# 364 — discard (blackhole) routes. `route <prefix> { discard; }` drops matching
# packets at the FIB lookup (the Cisco Null0 / Junos discard equivalent): silent on
# the wire, but attributable in `show counters` as discard-route. Proven live: traffic
# via the default forwards, traffic into the discarded range dies with the counter
# advancing, `show route`/`show routes` say "discard", and a commit that removes the
# discard route restores resolution via the default.
#
#   hostA 10.0.0.10 ─ e364a teraplane e364d ─ hostD 10.1.0.2 (default next-hop, owns 10.99.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e364
SOCK="$RUNDIR/$T.sock"

section "Topology (default egress + a discarded range)"
nsadd $T-a; nsadd $T-d
vlink ${T}a $T-a eth0; vlink ${T}d $T-d eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-d ip addr add 10.1.0.2/24 dev eth0; innns $T-d ip route add default via 10.1.0.1
innns $T-d ip addr add 10.99.0.10/32 dev eth0
DMAC=$(innns $T-d cat /sys/class/net/eth0/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}d { driver afpacket; address 10.1.0.1/24; }
}
routing {
    table main {
        route 0.0.0.0/0    { next-hop 10.1.0.2; }   # default via hostD
        route 10.66.0.0/16 { discard; }             # blackhole this range
    }
    neighbor 10.1.0.2 $DMAC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "the default forwards, the discarded range does not"
expect_ping "hostA reaches 10.99.0.10 via the default (hostD)" $T-a 10.99.0.10
expect_noping "10.66.0.10 is blackholed by the discard route"  $T-a 10.66.0.10

section "the discard is visible, and the drops are attributable"
expect_show "show route explains the discard"          "$SOCK" "discard" -- show route 10.66.0.10
expect_show "show routes lists the discard route"      "$SOCK" "10.66.0.0/16.*discard" -- show routes
expect_show "drops counted under discard-route"        "$SOCK" "discard-route[[:space:]]+[1-9]" -- show counters

section "removing the discard route live (commit) restores default resolution"
cat >"$RUNDIR/teraplane2.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}d { driver afpacket; address 10.1.0.1/24; }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 10.1.0.2; }
    }
    neighbor 10.1.0.2 $DMAC;
}
EOF
rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null && rc "$SOCK" commit -comment "e364 drop the discard" >/dev/null || fail "commit failed"
expect_show "10.66.0.10 now resolves via the default"  "$SOCK" "0.0.0.0/0|10.1.0.2" -- show route 10.66.0.10
expect_noshow "show routes no longer lists a discard"  "$SOCK" "discard" -- show routes
expect_noping "10.66.0.10 still fails (no such host behind hostD, not a blackhole)" $T-a 10.66.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
