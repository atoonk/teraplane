#!/usr/bin/env bash
# 467 - one prefix, two owners. A prefix that an interface address covers and
# that a static route also names has two writers for one FIB slot: the
# interface (its connected route) and the RIB (the static). The connected route
# wins while the address exists. This lab moves the slot between them inside a
# single commit, in both directions, and checks the result with packets:
#
#   - an address replaced by a next-hop route for its prefix must forward
#     afterwards (the address removal used to delete the route the RIB had just
#     installed, leaving no route at all until something else touched it);
#   - an address replaced by a discard must drop AS A DISCARD (counted and shown
#     as one), not as "no route";
#   - the way back, and an address added on top of a discard;
#   - a /32 and a /128 address answer for themselves (the router used to install
#     a connected route over its own local route, ARP for its own address and
#     never answer).
#
#   hostA 10.0.0.10 - e467a teraplane e467d - hostD 10.1.0.2 (also 10.1.22.9, 10.99.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e467
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-d
vlink ${T}a $T-a eth0; vlink ${T}d $T-d eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-d ip addr add 10.1.0.2/24 dev eth0;  innns $T-d ip route add default via 10.1.0.1
innns $T-d ip addr add 10.1.22.9/32 dev eth0
innns $T-d ip addr add 10.99.0.10/32 dev eth0
innns $T-d ip -6 addr add 2001:db8:d::2/64 dev eth0 nodad
innns $T-d ip -6 route add 2001:db8:77::1/128 via 2001:db8:d::1
DMAC=$(innns $T-d cat /sys/class/net/eth0/address)

# conf <file> <extra addresses on e467d> <extra routes in main>
conf() {
	cat >"$1" <<EOF2
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}d { driver afpacket; address 10.1.0.1/24; address 2001:db8:d::1/64; $2 }
}
routing {
    table main {
        route 10.99.0.0/24 { next-hop 10.1.0.2; }
        $3
    }
    neighbor 10.1.0.2 $DMAC;
}
EOF2
}
ADDR="address 10.1.22.1/24;"
NH="route 10.1.22.0/24 { next-hop 10.1.0.2; }"
DISC="route 10.1.22.0/24 { discard; }"
conf "$RUNDIR/addr.conf"      "$ADDR" ""
conf "$RUNDIR/nh.conf"        ""      "$NH"
conf "$RUNDIR/disc.conf"      ""      "$DISC"
conf "$RUNDIR/addr+nh.conf"   "$ADDR" "$NH"
conf "$RUNDIR/addr+disc.conf" "$ADDR" "$DISC"
conf "$RUNDIR/host.conf"      "$ADDR address 10.1.77.1/32; address 2001:db8:77::1/128;" ""

# go <conf> : one commit to that config; the lab stops when a commit is refused
go() {
	rc "$SOCK" config load "$RUNDIR/$1.conf" >/dev/null 2>&1 && rc "$SOCK" commit -comment "$T $1" >/dev/null 2>&1 \
		|| { fail "commit to $1 refused: $(rc "$SOCK" commit 2>&1 | tail -1)"; finish; exit 1; }
	sleep 0.5
}
route() { rc "$SOCK" show route "$1" 2>&1 | sed 's/\x1b\[[0-9;]*m//g'; }
# route_is <desc> <ip> <pattern> : `show route` must answer, and match
route_is() {
	local out; out=$(route "$2")
	if [ -z "$out" ]; then fail "$1 (show route $2 printed nothing)"; return; fi
	if printf '%s' "$out" | grep -qE "$3"; then pass "$1"; else fail "$1 (want /$3/ in: $(printf '%s' "$out" | tr '\n' ' '))"; fi
}
discards() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 == "drop" && $2 == "discard-route" { print $3; f = 1 } END { if (!f) print 0 }'; }

# The daemon boots from a copy: a commit rewrites the file it was started with,
# and every config below is loaded again later.
cp "$RUNDIR/addr.conf" "$RUNDIR/boot.conf"
start_teraplane "$RUNDIR/boot.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "the address owns its prefix"
expect_ping "hostA reaches 10.1.22.9 on the connected subnet" $T-a 10.1.22.9
route_is    "show route says connected"                        10.1.22.9 "connected"
expect_ping "hostA reaches 10.99.0.10 by the unrelated static" $T-a 10.99.0.10

section "one commit: the address goes, a next-hop route for its prefix arrives"
go nh
route_is    "show route says static via 10.1.0.2"                 10.1.22.9 "10\.1\.0\.2"
expect_ping "hostA still reaches 10.1.22.9, now by the static route" $T-a 10.1.22.9

section "one commit back: the route goes, the address returns"
go addr
route_is    "show route says connected again"         10.1.22.9 "connected"
expect_ping "hostA reaches 10.1.22.9 on the connected subnet" $T-a 10.1.22.9

section "one commit: the address goes, a discard for its prefix arrives"
before=$(discards)
go disc
route_is      "show route says discard"            10.1.22.9 "discard"
expect_noping "10.1.22.9 is dropped"               $T-a 10.1.22.9
after=$(discards)
[ "$after" -gt "$before" ] && pass "the drops are counted as discard-route ($before -> $after)" \
	|| fail "discard-route did not move ($before -> $after): the packets were dropped for another reason"
expect_ping   "the unrelated static still forwards" $T-a 10.99.0.10

section "one commit back: the discard goes, the address returns"
go addr
route_is    "show route says connected again"   10.1.22.9 "connected"
expect_ping "hostA reaches 10.1.22.9 again"     $T-a 10.1.22.9

section "an address beside a discard for the same prefix: connected wins"
go addr+disc
route_is    "show route says connected"                     10.1.22.9 "connected"
expect_ping "hostA reaches 10.1.22.9 with the discard configured" $T-a 10.1.22.9
expect_show "show rib lists the discard as shadowed" "$SOCK" "10\.1\.22\.0/24.*static.*shadowed" -- show rib
go disc
route_is      "the address removed: the discard takes over" 10.1.22.9 "discard"
expect_noping "10.1.22.9 is dropped"                        $T-a 10.1.22.9
go addr+disc
route_is    "the address added on top of the discard: connected" 10.1.22.9 "connected"
expect_ping "hostA reaches 10.1.22.9"                            $T-a 10.1.22.9

section "an address beside a next-hop route for the same prefix: connected wins"
go addr+nh
route_is    "show route says connected"   10.1.22.9 "connected"
expect_ping "hostA reaches 10.1.22.9"     $T-a 10.1.22.9
go nh
route_is    "the address removed: the static takes over" 10.1.22.9 "10\.1\.0\.2"
expect_ping "hostA reaches 10.1.22.9 by the static"      $T-a 10.1.22.9

section "a /32 and a /128 address answer for themselves"
go host
innns $T-d ip route replace 10.1.77.1/32 via 10.1.0.1
route_is     "10.1.77.1 is a local address"                  10.1.77.1 "local"
expect_ping  "hostD pings the /32 address on its own link"   $T-d 10.1.77.1
expect_ping  "hostA pings the /32 address across the router" $T-a 10.1.77.1
expect_ping6 "hostD pings the /128 address"                  $T-d 2001:db8:77::1
go addr
expect_noping  "the /32 address is gone after its removal"  $T-d 10.1.77.1
expect_noping6 "the /128 address is gone after its removal" $T-d 2001:db8:77::1
expect_ping    "the subnet address beside them is untouched" $T-a 10.1.22.9

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
