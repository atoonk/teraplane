#!/usr/bin/env bash
# 470 - a next-table leak and an interface address for the same prefix. A leak
# is a route like any other: it is a static candidate in the RIB, and it loses
# to the connected route of an address on the same prefix. (It used to be
# written into the FIB beside the RIB, over the connected route: the interface
# kept its address and its subnet was forwarded into the other table.)
#
# The same /24 lives in two places, so a packet says which route carried it:
# 10.1.22.9 exists only behind the interface in main, 10.1.22.77 only in table
# red. Checked with packets, by commit in both directions, through a commit
# that fails, and from a boot:
#
#   - the address alone: .9 answers, .77 does not;
#   - one commit replaces the address by the leak: .77 answers, .9 does not;
#   - both configured: connected wins, the leak is listed as shadowed;
#   - the address removed with the leak already there: the leak takes over,
#     and the address put back on top of it takes the prefix back;
#   - a failed commit in either direction leaves the owner it found;
#   - a daemon booted with both, and with the leak alone, agrees with the
#     daemon that got there by commit.
#
#   hostA 10.0.0.10 - e470a [main] e470d - hostD 10.1.0.2 (also 10.1.22.9)
#                           [red]  e470r - hostR 10.2.0.2 (also 10.1.22.77)
source "$(dirname "$0")/../lib/common.sh"
T=e470
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-d; nsadd $T-r
vlink ${T}a $T-a eth0; vlink ${T}d $T-d eth0; vlink ${T}r $T-r eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-d ip addr add 10.1.0.2/24 dev eth0;  innns $T-d ip route add default via 10.1.0.1
innns $T-d ip addr add 10.1.22.9/32 dev eth0
innns $T-r ip addr add 10.2.0.2/24 dev eth0;  innns $T-r ip route add default via 10.2.0.1
innns $T-r ip addr add 10.1.22.77/32 dev eth0

BADGEO="geoip { country-database /nonexistent/teraplane-470.mmdb; }"
# conf <file> <system extras> <extra addresses on e470d> <extra routes in main>
conf() {
	cat >"$1" <<EOF2
system { hostname $T; $2 }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}d { driver afpacket; address 10.1.0.1/24; $3 }
    ${T}r { driver afpacket; table red; address 10.2.0.1/24; }
}
routing {
    table main {
        $4
    }
    table red {
        route 10.1.22.0/24 { next-hop 10.2.0.2; }
        route 10.0.0.0/24 { next-table main; }
    }
}
EOF2
}
ADDR="address 10.1.22.1/24;"
LEAK="route 10.1.22.0/24 { next-table red; }"
conf "$RUNDIR/addr.conf"          ""        "$ADDR" ""
conf "$RUNDIR/leak.conf"          ""        ""      "$LEAK"
conf "$RUNDIR/addr+leak.conf"     ""        "$ADDR" "$LEAK"
conf "$RUNDIR/leak-bad.conf"      "$BADGEO" ""      "$LEAK"
conf "$RUNDIR/addr-bad.conf"      "$BADGEO" "$ADDR" ""
conf "$RUNDIR/addr+leak-bad.conf" "$BADGEO" "$ADDR" "$LEAK"

strip() { sed 's/\x1b\[[0-9;]*m//g'; }
# try <conf> : load and commit; prints the commit's output, returns its status
try() { rc "$SOCK" config load "$RUNDIR/$1.conf" >/dev/null 2>&1 || { echo "config load failed"; return 9; }; rc "$SOCK" commit -comment "$T $1" 2>&1 | strip; return "${PIPESTATUS[0]}"; }
# go <conf> : one commit to that config; the lab stops when a commit is refused
go() {
	local out
	out=$(try "$1") || { fail "commit to $1 refused: $(printf '%s' "$out" | tail -1)"; finish; exit 1; }
	sleep 0.5
}
# must_fail <conf> <what>
must_fail() {
	local out
	if out=$(try "$1"); then fail "$2: the commit was accepted"; return; fi
	printf '%s' "$out" | grep -qi "geoip" && pass "$2: the commit fails on the geoip database" \
		|| fail "$2: the commit failed for another reason: $(printf '%s' "$out" | tail -1)"
	# The candidate still holds the failed change; drop it so the next load starts clean.
	rc "$SOCK" discard >/dev/null 2>&1 || true
}
# route_is <desc> <pattern> / route_not <desc> <pattern> : `show route 10.1.22.200`,
# an address of the prefix that no host has, so the answer is the route for the
# prefix and never the host route of a neighbour learned in an earlier section.
route_is() {
	local out; out=$(rc "$SOCK" show route 10.1.22.200 2>&1 | strip)
	if [ -z "$out" ]; then fail "$1 (show route printed nothing)"; return; fi
	if printf '%s' "$out" | grep -qE "$2"; then pass "$1"; else fail "$1 (want /$2/ in: $(printf '%s' "$out" | tr '\n' ' '))"; fi
}
route_not() {
	local out; out=$(rc "$SOCK" show route 10.1.22.200 2>&1 | strip)
	if [ -z "$out" ]; then fail "$1 (show route printed nothing)"; return; fi
	if printf '%s' "$out" | grep -qE "$2"; then fail "$1 (found /$2/ in: $(printf '%s' "$out" | tr '\n' ' '))"; else pass "$1"; fi
}
# quiet <desc> <dst> : three pings from hostA, none answered. It runs after a
# ping that did answer, so the path up to the router is known to be warm.
quiet() { if innns $T-a ping -c3 -i0.3 -W1 "$2" >/dev/null 2>&1; then fail "$1 (it answered)"; else pass "$1"; fi; }
# connected <when> : the address owns the prefix, in the RIB, the FIB and on the wire
connected() {
	route_is      "$1: the RIB selects the connected route"   "selected: connected"
	route_is      "$1: the FIB entry is the connected route"  "FIB: 10\.1\.22\.0/24 \(connected\)"
	route_not     "$1: the lookup does not leave main"        "leaked via next-table"
	expect_ping   "$1: hostA reaches 10.1.22.9 behind the interface" $T-a 10.1.22.9
	quiet         "$1: 10.1.22.77 in table red does not answer"      10.1.22.77
	expect_ping   "$1: the router answers on 10.1.22.1"              $T-a 10.1.22.1
}
# leaked <when> : the leak owns the prefix
leaked() {
	route_is      "$1: the RIB selects the leak"               "selected: static \(distance 1\) next-table red"
	route_is      "$1: the FIB lookup goes through table red"  "leaked via next-table to red"
	route_not     "$1: no connected route is left in the way"  "connected"
	expect_ping   "$1: hostA reaches 10.1.22.77 in table red"  $T-a 10.1.22.77
	quiet         "$1: 10.1.22.9 behind the interface does not answer" 10.1.22.9
}
stopd() { kill "$1"; for _ in $(seq 1 50); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
	kill -0 "$1" 2>/dev/null && fail "the daemon did not stop on SIGTERM"; rm -f "$SOCK"; }
# boot <conf> : a daemon started on that config. It boots from a copy: a commit
# rewrites the file a daemon was started with, and every config is used again.
boot() {
	cp "$RUNDIR/$1.conf" "$RUNDIR/boot.conf"
	start_teraplane "$RUNDIR/boot.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start on $1"; finish; exit 1; }
	innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
}

boot addr

section "the address owns its prefix"
connected "at boot"

section "one commit: the address goes, a leak for its prefix arrives"
go leak
leaked "after the commit"

section "one commit back: the leak goes, the address returns"
go addr
connected "after the commit"

section "an address beside a leak for the same prefix: connected wins"
go addr+leak
connected "both configured"
expect_show "show rib lists the leak as shadowed" "$SOCK" "10\.1\.22\.0/24.*static.*next-table red.*shadowed" -- show rib
expect_noshow "show routes has no leak for the prefix" "$SOCK" "10\.1\.22\.0/24 *next-table" -- show routes

section "the address removed: the leak that was waiting takes over"
go leak
leaked "the address removed"
expect_show "show routes lists the leak" "$SOCK" "10\.1\.22\.0/24 *next-table red" -- show routes

section "the address added on top of the leak: connected takes the prefix back"
go addr+leak
connected "the address added"

section "a failed commit that would hand the prefix to the leak"
must_fail leak-bad "address out, leak in"
connected "after the failed commit"
go addr
must_fail leak-bad "address out, leak in, with no leak configured before"
connected "after the failed commit"
route_not "no leak is left behind as a candidate" "next-table"

section "a failed commit that would hand the prefix to the address"
go leak
must_fail addr-bad "leak out, address in"
leaked "after the failed commit"
must_fail addr+leak-bad "address in beside the leak"
leaked "after the failed commit"

section "a daemon booted with both agrees with the one that got there by commit"
stopd "$LASTPID"
boot addr+leak
connected "booted with both"
go leak
leaked "the booted daemon, address removed"

section "a daemon booted with the leak alone"
stopd "$LASTPID"
boot leak
leaked "booted with the leak"
go addr+leak
connected "the booted daemon, address added"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
