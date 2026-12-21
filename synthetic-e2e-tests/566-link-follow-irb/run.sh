#!/usr/bin/env bash
# 566 - An irb unit follows its bridge domain: routing uses it while a member
# port is up, and not once every member has lost its carrier.
#
#   [client 10.9.0.2] -- e566c 10.9.0.1/24
#                        Teraplane  bd1: e566a, e566b; irb.10 10.66.0.1/24
#   [h1 10.66.0.2] -- e566a                     [h2 10.66.0.3] -- e566b
#   [peer B 10.0.1.2] -- e566d 10.0.1.1/24
#
#   203.0.113.0/24 { next-hop 10.66.0.2; next-hop 10.0.1.2 distance 30; }
#   floating: through the irb unit, then through B. 203.0.113.1 is on h1 and
#   on B, so the client is answered either way.
#
# With no commit:
#   - h2's link down (one member of two): the irb subnet and the route through
#     it stay, and the client still reaches h1 across the irb;
#   - h1's link down too (every member): 10.66.0.0/24 leaves the table, the
#     floating route moves to B, and `show interfaces` says irb.10 is not
#     routed because its members are down; the router's own 10.66.0.1 still
#     answers the client;
#   - h1's link back: after h1's port's up hold, and no hold of the irb's own,
#     the subnet and the route through the irb are back, and h1 answers
#     through the irb again.
source "$(dirname "$0")/../lib/common.sh"
T=e566
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-4}
F4=203.0.113.0/24 IN4=203.0.113.1

section "Topology"
nsadd $T-c; nsadd $T-h1; nsadd $T-h2; nsadd $T-b
vlink ${T}c $T-c eth0; vlink ${T}a $T-h1 eth0; vlink ${T}b $T-h2 eth0; vlink ${T}d $T-b eth0
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
innns $T-h1 ip addr add 10.66.0.2/24 dev eth0
innns $T-h1 ip addr add $IN4/32 dev lo
innns $T-h1 ip route add default via 10.66.0.1
innns $T-h2 ip addr add 10.66.0.3/24 dev eth0
innns $T-h2 ip route add default via 10.66.0.1
innns $T-b ip addr add 10.0.1.2/24 dev eth0
innns $T-b ip addr add $IN4/32 dev lo
innns $T-b ip route add 10.9.0.0/24 via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    ${T}a { driver afpacket; bridge-domain bd1; }
    ${T}b { driver afpacket; bridge-domain bd1; }
    ${T}d { driver afpacket; address 10.0.1.1/24; }
    irb { unit 10 { address 10.66.0.1/24; } }
}
bridge-domains {
    bd1 { l3-interface irb.10; }
}
routing {
    table main {
        route $F4 { next-hop 10.66.0.2; next-hop 10.0.1.2 distance 30; }
    }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# routes: the FIB as `show routes` prints it; "absent" is never read off a
# query that failed.
routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes >/dev/null && [ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
# irb_row: irb.10's row of `show interfaces`, and its routing line in the detail
irb_row() { rc "$SOCK" show interfaces 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 == "irb.10"'; }
irb_detail() { rc "$SOCK" show interfaces irb.10 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep "routing:"; }
irb_not_routed() { irb_detail | grep -q "not eligible (members-down)"; }
irb_routed() { irb_detail | grep -q "routing: eligible"; }
# h1_by_irb: the client's ping to 203.0.113.1 reaches h1 (h1 counts it)
icmp_in() { innns "$1" ip -s -j link show eth0 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["stats64"]["rx"]["packets"])'; }
by() { # <ns> <what>: the client's pings to 203.0.113.1 are answered and arrive at ns
	local b a ok=0
	b=$(icmp_in "$1")
	for _ in 1 2 3; do innns $T-c ping -c3 -i0.2 -W1 $IN4 >/dev/null 2>&1 && { ok=1; break; }; done
	a=$(icmp_in "$1")
	[ "$ok" = 1 ] && pass "$2: the client reaches $IN4" || fail "$2: the client does not reach $IN4"
	[ $((a - b)) -ge 3 ] && pass "$2: the pings arrive at $1 ($((a - b)) frames)" || fail "$2: $((a - b)) frames at $1, want 3 or more"
}

section "both members up"
expect_eventually "the FIB has the connected 10.66.0.0/24" $LINK_BOUND_S fib_has 10.66.0.0/24
expect_eventually "the FIB has $F4 via 10.66.0.2" $LINK_BOUND_S fib_via $F4 10.66.0.2
expect_eventually "show interfaces: irb.10 is routed" $LINK_BOUND_S irb_routed
by $T-h1 "up"

section "one member of two loses its carrier: the irb stays"
innns $T-h2 ip link set eth0 down
# Long enough for the down to be read and the domain re-derived.
sleep 2
fib_has 10.66.0.0/24 && pass "one member down: 10.66.0.0/24 stays" || fail "one member down: 10.66.0.0/24 left the table"
fib_via $F4 10.66.0.2 && pass "one member down: $F4 stays via 10.66.0.2" || fail "one member down: $F4 is not via 10.66.0.2"
irb_routed && pass "one member down: irb.10 is routed" || fail "one member down: $(irb_detail)"
by $T-h1 "one member down"

section "every member loses its carrier: no commit"
innns $T-h1 ip link set eth0 down
expect_eventually "the connected 10.66.0.0/24 left the table" $LINK_BOUND_S fib_lacks 10.66.0.0/24
expect_eventually "the floating $F4 moved to 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
expect_eventually "show interfaces: irb.10 is not routed (members-down)" $LINK_BOUND_S irb_not_routed
row=$(irb_row)
[ "$(awk '{print $NF}' <<<"$row")" = "down(members-down)" ] && pass "show interfaces: irb.10 STATE down(members-down)" || fail "show interfaces row: $row"
by $T-b "every member down"
expect_ping "every member down: the router's own 10.66.0.1 still answers the client" $T-c 10.66.0.1

section "one member back: the irb returns after the hold"
innns $T-h1 ip link set eth0 up
# Linux took h1's default route away with its link: give it back, or h1 has
# no way to answer the client.
innns $T-h1 ip route replace default via 10.66.0.1
expect_eventually "the connected 10.66.0.0/24 is back" $LINK_BOUND_S fib_has 10.66.0.0/24
# The member's up hold (a second) and no second one of the irb's own.
[ "$WAIT_ELAPSED_MS" -ge 500 ] && [ "$WAIT_ELAPSED_MS" -lt 2500 ] &&
	pass "the subnet came back after the member's up hold alone (${WAIT_ELAPSED_MS}ms)" ||
	fail "the subnet came back after ${WAIT_ELAPSED_MS}ms, want the member's up hold of a second"
expect_eventually "$F4 is back via 10.66.0.2" $LINK_BOUND_S fib_via $F4 10.66.0.2
expect_eventually "show interfaces: irb.10 is routed again" $LINK_BOUND_S irb_routed
by $T-h1 "one member back"

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
