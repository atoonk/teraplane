#!/usr/bin/env bash
# 551 - a static route finds its next hop again when the sub-interface the
# next hop is on goes away in one commit and comes back in the next.
#
#   [c] 192.0.2.2 -- e551a 192.0.2.1/24  Teraplane  e551b.270 198.51.100.1/24 -- eth0.270 198.51.100.2 [p]
#                    2001:db8:1::1/64               2001:db8:2::1/64             lo 203.0.113.1, 2001:db8:3::1
#   table main { route 0.0.0.0/0 { next-hop 198.51.100.2; }  route ::/0 { next-hop 2001:db8:2::2; } }
#
# A commit moves the sub-interface to VLAN 271 (the peer is not on it), the
# next one puts it back on 270. What it holds Teraplane to: with VLAN 270 back
# exactly as it was, both default routes show their next hop again and forward
# again. The same after a `commit -confirm` of the move rolls back by itself.
source "$(dirname "$0")/../lib/common.sh"
T=e551
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
NH4=198.51.100.2 NH6=2001:db8:2::2
FAR4=203.0.113.1 FAR6=2001:db8:3::1

section "Topology"
nsadd $T-c; nsadd $T-p
vlink ${T}a $T-c eth0
vlink ${T}b $T-p eth0
innns $T-c ip addr add 192.0.2.2/24 dev eth0
innns $T-c ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
innns $T-c ip route add default via 192.0.2.1
innns $T-c ip -6 route add default via 2001:db8:1::1
innns $T-p ip link add link eth0 name eth0.270 type vlan id 270
innns $T-p ip link set eth0.270 up
innns $T-p ip addr add $NH4/24 dev eth0.270
innns $T-p ip -6 addr add $NH6/64 dev eth0.270 nodad
innns $T-p ip addr add $FAR4/32 dev lo
innns $T-p ip -6 addr add $FAR6/128 dev lo
innns $T-p ip route add 192.0.2.0/24 via 198.51.100.1
innns $T-p ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 192.0.2.1/24; address 2001:db8:1::1/64; }
    ${T}b { driver afpacket; vlan 270 { address 198.51.100.1/24; address 2001:db8:2::1/64; } }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop $NH4; }
        route ::/0 { next-hop $NH6; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

# has_default <prefix> <next-hop>: show routes has the prefix with its next hop
has_default() {
	local o; o=$(rc "$SOCK" show routes 2>/dev/null) || return 2
	# grep reads it all (no -q): an early exit would SIGPIPE sed, a failure under pipefail
	printf '%s\n' "$o" | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^$1 .*$2( |\$)" >/dev/null
}
check() {
	expect_eventually "0.0.0.0/0 has next hop $NH4" 5 has_default 0.0.0.0/0 $NH4
	expect_eventually "::/0 has next hop $NH6" 5 has_default ::/0 $NH6
	expect_ping  "$1: c reaches $FAR4 through the default route" $T-c $FAR4
	expect_ping6 "$1: c reaches $FAR6 through the default route" $T-c $FAR6
}
# vlan_move <from> <to>: the sub-interface changes VLAN and keeps its addresses,
# so the routes stay valid: a commit that only deleted it would be refused.
vlan_move() {
	rc "$SOCK" delete interfaces ${T}b vlan $1 >/dev/null 2>&1
	rc "$SOCK" set interfaces ${T}b vlan $2 address 198.51.100.1/24 >/dev/null 2>&1
	rc "$SOCK" set interfaces ${T}b vlan $2 address 2001:db8:2::1/64 >/dev/null 2>&1
}
# Whole output first, then the match: grep -q exits at the first hit, and
# under pipefail the writer's SIGPIPE would fail the pipe.
has_vlan() { local o; o=$(rc "$SOCK" show config 2>/dev/null); printf '%s\n' "$o" | grep -E "vlan $1( |\$)" >/dev/null; }

section "before"
check "before"

section "VLAN 270 becomes 271 in one commit, 270 again in the next"
vlan_move 270 271
expect_ok "commit: VLAN 271 in place of 270" rc "$SOCK" commit
expect_noping "on VLAN 271 the peer is not there: c does not reach $FAR4" $T-c $FAR4
vlan_move 271 270
expect_ok "commit: VLAN 270 again" rc "$SOCK" commit
check "VLAN 270 back"

section "VLAN 270 becomes 271 by a commit -confirm that rolls back by itself"
vlan_move 270 271
expect_ok "commit -confirm 3s: VLAN 271 in place of 270" rc "$SOCK" commit -confirm 3s
# The move took: without this, a move that failed would leave 270 in place
# and the rollback check below would pass with nothing rolled back.
if has_vlan 271 && ! has_vlan 270; then pass "VLAN 271 runs in place of 270 before the rollback"; else fail "the move to VLAN 271 did not take"; fi
expect_eventually "rolled back: VLAN 270 is in the config again" 10 has_vlan 270
check "rolled back"

counters=$(rc "$SOCK" show counters 2>/dev/null)
if printf '%s\n' "$counters" | grep -iE "panic.*[1-9]" >/dev/null; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ "$FAIL" -gt 0 ] && rc "$SOCK" show routes
finish
