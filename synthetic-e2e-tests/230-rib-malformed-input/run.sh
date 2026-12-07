#!/usr/bin/env bash
# 230 — RIB agent input validation. Routes pushed by an external source are attacker/operator-controlled,
# so malformed ones must be rejected with a 400 - never installed, never crashing the daemon, never
# masking operator error. This battery feeds bad prefixes, bad and unspecified next-hops, a family
# mismatch, and a nonexistent table, then confirms a valid route still installs and the box is healthy.
# The unspecified-next-hop case pins fix #18 (0.0.0.0 was accepted and recursively resolved via the
# default gateway).
#
#   hostA 10.0.0.10 ─ e230a teraplane e230b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e230
SOCK="$RUNDIR/$T.sock"

section "Topology (a default route is present, so a bad 0.0.0.0 next-hop could resolve via it)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 10.9.0.2; }
    }
    neighbor 10.9.0.2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1

section "malformed routes are rejected with a 400 (never installed)"
ribbad() { local d="$1"; shift; if rc "$SOCK" rib add bgp "$@" >/dev/null 2>&1; then fail "$d (unexpectedly accepted)"; else pass "$d"; fi; }
ribbad "prefix 'thisinvalid:/32' rejected"          "thisinvalid:/32" "10.9.0.2"
ribbad "garbage prefix 'notaprefix' rejected"       "notaprefix"      "10.9.0.2"
ribbad "over-wide mask /33 rejected"                "10.5.0.0/33"     "10.9.0.2"
ribbad "unspecified next-hop 0.0.0.0 rejected (#18)" "172.16.0.0/12"  "0.0.0.0"
ribbad "unspecified v6 next-hop :: rejected (#18)"  "2001:db8::/32"   "::"
ribbad "garbage next-hop rejected"                  "10.5.0.0/24"     "not-an-ip"
ribbad "v4-prefix/v6-next-hop family mismatch rejected" "10.5.0.0/24" "2001:db8::1"
if rc "$SOCK" rib add bgp 10.5.0.0/24 10.9.0.2 -table nope >/dev/null 2>&1; then fail "nonexistent table accepted"; else pass "route into a nonexistent table rejected"; fi

section "none of the bad pushes leaked into the FIB"
# the bogus 172.16.0.0/12 must NOT have been installed; 172.16.5.5 falls to the default route instead
expect_noshow "no bogus 172.16.0.0/12 route was installed" "$SOCK" "172.16.0.0/12" -- show route 172.16.5.5
expect_show   "172.16.5.5 falls through to the default route, not an injected /12" "$SOCK" "0.0.0.0/0" -- show route 172.16.5.5

section "a valid route still installs and the daemon is healthy"
expect_ok   "a well-formed route is accepted" rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.2
expect_ping "traffic follows the valid route" $T-a 10.20.0.10
expect_show "the management API is responsive" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (a bad push crashed teraplane)"; else pass "panics counter is zero"; fi
finish
