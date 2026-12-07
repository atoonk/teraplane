#!/usr/bin/env bash
# 469 - an address that changes its prefix length, and two addresses whose
# subnets overlap. Both are one interface holding two prefixes that share
# bits, and both are edited live:
#
#   - 10.1.0.1/24 becomes 10.1.0.1/16 (and a /64 becomes a /48). The engine
#     applies that as "add the new prefix, remove the old one", and the removal
#     used to go by IP: it took the address itself off the interface, so the
#     router stopped answering for the address it still showed in its config.
#     The same in reverse, and through a commit that fails.
#   - 10.2.0.1/16 beside 10.2.0.2/24 on one interface: removing both in one
#     commit used to leave the /16 connected route behind, and a failed commit
#     that added both left a /24.
#
# Every state is checked against what the FIB says for an address inside the
# narrow subnet and for one only the wide subnet covers, and with packets.
#
#   hostA 10.0.0.10 - e469a teraplane e469d - hostD 10.1.0.2, 10.1.200.9, 10.2.0.9, 10.2.200.9
source "$(dirname "$0")/../lib/common.sh"
T=e469
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-d
vlink ${T}a $T-a eth0; vlink ${T}d $T-d eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-d ip addr add 10.1.0.2/16 dev eth0;   innns $T-d ip addr add 10.1.200.9/16 dev eth0
innns $T-d ip addr add 10.2.0.9/16 dev eth0;   innns $T-d ip addr add 10.2.200.9/16 dev eth0
innns $T-d ip route add default via 10.1.0.1
innns $T-d ip -6 addr add 2001:db8:d::2/48 dev eth0 nodad
innns $T-d ip -6 addr add 2001:db8:d:200::9/48 dev eth0 nodad
innns $T-d ip -6 route add default via 2001:db8:d::1

BADGEO="geoip { country-database /nonexistent/teraplane-469.mmdb; }"
# conf <file> <system extras> <addresses on e469d>
conf() {
	cat >"$1" <<EOF2
system { hostname $T; $2 }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}d { driver afpacket; $3 }
}
routing { table main { } }
EOF2
}
NARROW="address 10.1.0.1/24; address 2001:db8:d::1/64;"
WIDE="address 10.1.0.1/16; address 2001:db8:d::1/48;"
O16="address 10.2.0.1/16;"
O24="address 10.2.0.2/24;"
conf "$RUNDIR/narrow.conf"     ""        "$NARROW"
conf "$RUNDIR/wide.conf"       ""        "$WIDE"
conf "$RUNDIR/wide-bad.conf"   "$BADGEO" "$WIDE"
conf "$RUNDIR/narrow-bad.conf" "$BADGEO" "$NARROW"
conf "$RUNDIR/both.conf"       ""        "$NARROW $O16 $O24"
conf "$RUNDIR/both-bad.conf"   "$BADGEO" "$NARROW $O16 $O24"
conf "$RUNDIR/o16.conf"        ""        "$NARROW $O16"
conf "$RUNDIR/o24.conf"        ""        "$NARROW $O24"
# The daemon boots from a copy: a commit rewrites the file it was started with.
cp "$RUNDIR/narrow.conf" "$RUNDIR/boot.conf"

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
# fib_is <desc> <ip> <pattern> : the FIB line of `show route <ip>` must match.
# The addresses asked about are ones no host holds: a neighbor that resolved
# has a host route of its own, and that would answer in place of the subnet.
fib_is() {
	local out; out=$(rc "$SOCK" show route "$2" 2>&1 | strip | grep -E '^ *FIB:')
	if [ -z "$out" ]; then fail "$1 (show route $2 printed no FIB line)"; return; fi
	if printf '%s' "$out" | grep -qE "$3"; then pass "$1"; else fail "$1 (want /$3/ in: $out)"; fi
}
# A destination that must not answer gets one short try: retries only help a
# ping that is meant to succeed, and the FIB check beside each one says why.
noping()  { if innns "$2" ping -c3 -i0.2 -W1 "$3" >/dev/null 2>&1; then fail "$1 (unexpectedly answered)"; else pass "$1"; fi; }
noping6() { if innns "$2" ping -6 -c3 -i0.2 -W1 "$3" >/dev/null 2>&1; then fail "$1 (unexpectedly answered)"; else pass "$1"; fi; }
# Nothing a host remembers may stand in for the router: every ping resolves anew.
forget() { innns $T-d ip neigh flush dev eth0 >/dev/null 2>&1; innns $T-d ip -6 neigh flush dev eth0 >/dev/null 2>&1; innns $T-a ip neigh flush dev eth0 >/dev/null 2>&1; }

# narrow <when> : the interface holds 10.1.0.1/24 and 2001:db8:d::1/64
narrow() {
	forget
	fib_is         "$1: 10.1.0.77 is on the connected /24"          10.1.0.77          "FIB: 10\.1\.0\.0/24 \(connected\)"
	fib_is         "$1: 10.1.200.77 has no route"                   10.1.200.77        "FIB: no match"
	fib_is         "$1: 2001:db8:d::77 is on the connected /64"     2001:db8:d::77     "FIB: 2001:db8:d::/64 \(connected\)"
	fib_is         "$1: 2001:db8:d:200::77 has no route"            2001:db8:d:200::77 "FIB: no match"
	expect_ping    "$1: hostD pings the router's 10.1.0.1"         $T-d 10.1.0.1
	expect_ping6   "$1: hostD pings the router's 2001:db8:d::1"    $T-d 2001:db8:d::1
	expect_ping    "$1: hostA pings 10.1.0.1 across the router"    $T-a 10.1.0.1
	expect_ping    "$1: hostA reaches 10.1.0.2"                    $T-a 10.1.0.2
	expect_ping6   "$1: hostA reaches 2001:db8:d::2"               $T-a 2001:db8:d::2
	noping         "$1: hostA does not reach 10.1.200.9"           $T-a 10.1.200.9
	noping6        "$1: hostA does not reach 2001:db8:d:200::9"    $T-a 2001:db8:d:200::9
}
# wide <when> : the interface holds 10.1.0.1/16 and 2001:db8:d::1/48
wide() {
	forget
	fib_is       "$1: 10.1.0.77 is on the connected /16"            10.1.0.77          "FIB: 10\.1\.0\.0/16 \(connected\)"
	fib_is       "$1: 10.1.200.77 is on the connected /16"          10.1.200.77        "FIB: 10\.1\.0\.0/16 \(connected\)"
	fib_is       "$1: 2001:db8:d::77 is on the connected /48"       2001:db8:d::77     "FIB: 2001:db8:d::/48 \(connected\)"
	fib_is       "$1: 2001:db8:d:200::77 is on the connected /48"   2001:db8:d:200::77 "FIB: 2001:db8:d::/48 \(connected\)"
	expect_ping  "$1: hostD pings the router's 10.1.0.1"           $T-d 10.1.0.1
	expect_ping6 "$1: hostD pings the router's 2001:db8:d::1"      $T-d 2001:db8:d::1
	expect_ping  "$1: hostA pings 10.1.0.1 across the router"      $T-a 10.1.0.1
	expect_ping  "$1: hostA reaches 10.1.0.2"                      $T-a 10.1.0.2
	expect_ping  "$1: hostA reaches 10.1.200.9"                    $T-a 10.1.200.9
	expect_ping6 "$1: hostA reaches 2001:db8:d::2"                 $T-a 2001:db8:d::2
	expect_ping6 "$1: hostA reaches 2001:db8:d:200::9"             $T-a 2001:db8:d:200::9
}
# no_overlap <when> : neither 10.2.0.0/16 nor 10.2.0.0/24 is on the interface
no_overlap() {
	fib_is        "$1: 10.2.0.77 has no route"            10.2.0.77   "FIB: no match"
	fib_is        "$1: 10.2.200.77 has no route"          10.2.200.77 "FIB: no match"
	noping        "$1: hostA does not reach 10.2.0.9"    $T-a 10.2.0.9
	noping        "$1: hostA does not reach 10.2.200.9"  $T-a 10.2.200.9
}
# overlap <when> : both 10.2.0.1/16 and 10.2.0.2/24 are on the interface
overlap() {
	forget
	fib_is      "$1: 10.2.0.77 is on the connected /24"     10.2.0.77   "FIB: 10\.2\.0\.0/24 \(connected\)"
	fib_is      "$1: 10.2.200.77 is on the connected /16"   10.2.200.77 "FIB: 10\.2\.0\.0/16 \(connected\)"
	expect_ping "$1: hostA reaches 10.2.0.9"               $T-a 10.2.0.9
	expect_ping "$1: hostA reaches 10.2.200.9"             $T-a 10.2.200.9
	expect_ping "$1: hostA pings the router's 10.2.0.1"    $T-a 10.2.0.1
	expect_ping "$1: hostA pings the router's 10.2.0.2"    $T-a 10.2.0.2
}

start_teraplane "$RUNDIR/boot.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "at boot: a /24 and a /64"
narrow "at boot"
no_overlap "at boot"

section "one commit: the /24 becomes a /16, the /64 a /48"
go wide
wide "widened"

section "one commit back: the /16 becomes a /24, the /48 a /64"
go narrow
narrow "narrowed"

section "a failed commit that widens changes nothing"
must_fail wide-bad "widen"
narrow "after the failed commit"

section "a failed commit that narrows changes nothing"
go wide
must_fail narrow-bad "narrow"
wide "after the failed commit"
go narrow

section "two overlapping subnets on one interface"
go both
overlap "added in one commit"
narrow  "beside the overlapping pair"

section "both removed in one commit: no connected route stays behind"
go narrow
no_overlap "both removed"

section "a failed commit that adds both leaves neither"
must_fail both-bad "add both"
no_overlap "after the failed commit"

section "the /24 removed alone: the /16 covers its hosts"
go both
go o16
fib_is        "10.2.0.77 is on the connected /16"             10.2.0.77   "FIB: 10\.2\.0\.0/16 \(connected\)"
fib_is        "10.2.200.77 is on the connected /16"           10.2.200.77 "FIB: 10\.2\.0\.0/16 \(connected\)"
expect_ping   "hostA reaches 10.2.0.9 through the /16"       $T-a 10.2.0.9
expect_ping   "hostA pings the router's 10.2.0.1"            $T-a 10.2.0.1
noping        "10.2.0.2 no longer answers"                   $T-a 10.2.0.2

section "the /16 removed alone: the /24 stays"
go both
go o24
fib_is        "10.2.0.77 is on the connected /24"             10.2.0.77   "FIB: 10\.2\.0\.0/24 \(connected\)"
fib_is        "10.2.200.77 has no route"                      10.2.200.77 "FIB: no match"
expect_ping   "hostA reaches 10.2.0.9"                       $T-a 10.2.0.9
expect_ping   "hostA pings the router's 10.2.0.2"            $T-a 10.2.0.2
noping        "hostA does not reach 10.2.200.9"              $T-a 10.2.200.9
noping        "10.2.0.1 no longer answers"                   $T-a 10.2.0.1
go narrow
no_overlap "both gone again"
fib_is      "at the end: 10.1.0.77 is on the connected /24" 10.1.0.77 "FIB: 10\.1\.0\.0/24 \(connected\)"
expect_ping "at the end: hostA reaches 10.1.0.2"           $T-a 10.1.0.2

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
