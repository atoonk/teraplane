#!/usr/bin/env bash
# 468 - a commit that fails changes nothing. The commit here takes an address
# off an interface and puts a static route on the same prefix, and carries one
# more change that cannot be applied (a geoip database that does not open). The
# route world is told about the new address set before the failing part runs,
# and told to forget it again by the revert. Afterwards the interface must
# still route its own subnet:
#
#   - a /24 and a /64 replaced by a next-hop route, then by a discard (the
#     static used to go in over the connected route and come out again, and
#     nothing put the connected route back: the interface kept its address,
#     answered ARP, and had no route to its own subnet until a restart);
#   - a /32 host address replaced by a route for the same /32 (the same, for
#     the address's local route);
#   - the same commits without the failing part must then land.
#
#   hostA 10.0.0.10 - e468a teraplane e468d - hostD 10.1.0.2 (also 10.1.22.9, 2001:db8:22::9)
source "$(dirname "$0")/../lib/common.sh"
T=e468
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-d
vlink ${T}a $T-a eth0; vlink ${T}d $T-d eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-d ip addr add 10.1.0.2/24 dev eth0;  innns $T-d ip route add default via 10.1.0.1
innns $T-d ip addr add 10.1.22.9/32 dev eth0
innns $T-d ip -6 addr add 2001:db8:d::2/64 dev eth0 nodad
innns $T-d ip -6 addr add 2001:db8:22::9/128 dev eth0 nodad
innns $T-d ip -6 route add default via 2001:db8:d::1
innns $T-d ip route add 10.1.77.1/32 via 10.1.0.1
DMAC=$(innns $T-d cat /sys/class/net/eth0/address)

BADGEO="geoip { country-database /nonexistent/teraplane-468.mmdb; }"
# conf <file> <system extras> <extra addresses on e468d> <extra routes in main>
conf() {
	cat >"$1" <<EOF2
system { hostname $T; $2 }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}d { driver afpacket; address 10.1.0.1/24; address 2001:db8:d::1/64; $3 }
}
routing {
    table main {
        $4
    }
    neighbor 10.1.0.2 $DMAC;
}
EOF2
}
ADDR="address 10.1.22.1/24; address 2001:db8:22::1/64; address 10.1.77.1/32;"
NH="route 10.1.22.0/24 { next-hop 10.1.0.2; } route 2001:db8:22::/64 { next-hop 2001:db8:d::2; } route 10.1.77.1/32 { next-hop 10.1.0.2; }"
DISC="route 10.1.22.0/24 { discard; } route 2001:db8:22::/64 { discard; } route 10.1.77.1/32 { discard; }"
conf "$RUNDIR/addr.conf"     ""        "$ADDR" ""
conf "$RUNDIR/nh-bad.conf"   "$BADGEO" ""      "$NH"
conf "$RUNDIR/disc-bad.conf" "$BADGEO" ""      "$DISC"
conf "$RUNDIR/nh.conf"       ""        ""      "$NH"
conf "$RUNDIR/disc.conf"     ""        ""      "$DISC"
# The daemon boots from a copy: a commit rewrites the file it was started with.
cp "$RUNDIR/addr.conf" "$RUNDIR/boot.conf"

strip() { sed 's/\x1b\[[0-9;]*m//g'; }
# try <conf> : load and commit; prints the commit's output, returns its status
try() { rc "$SOCK" config load "$RUNDIR/$1.conf" >/dev/null 2>&1 || { echo "config load failed"; return 9; }; rc "$SOCK" commit -comment "$T $1" 2>&1 | strip; return "${PIPESTATUS[0]}"; }
route_is() { # <desc> <ip> <pattern>
	local out; out=$(rc "$SOCK" show route "$2" 2>&1 | strip)
	if [ -z "$out" ]; then fail "$1 (show route $2 printed nothing)"; return; fi
	if printf '%s' "$out" | grep -qE "$3"; then pass "$1"; else fail "$1 (want /$3/ in: $(printf '%s' "$out" | tr '\n' ' '))"; fi
}
# owned <when> : the interface routes its subnets and answers for its addresses
owned() {
	route_is     "$1: 10.1.22.0/24 is connected"       10.1.22.9      "connected"
	route_is     "$1: 2001:db8:22::/64 is connected"   2001:db8:22::9 "connected"
	route_is     "$1: 10.1.77.1 is a local address"    10.1.77.1      "local"
	expect_ping  "$1: hostA reaches 10.1.22.9"         $T-a 10.1.22.9
	expect_ping6 "$1: hostA reaches 2001:db8:22::9"    $T-a 2001:db8:22::9
	expect_ping  "$1: hostA pings the /32 address"     $T-a 10.1.77.1
	expect_ping  "$1: hostD pings the /32 address"     $T-d 10.1.77.1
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

start_teraplane "$RUNDIR/boot.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "before"
owned "at boot"

section "a failed commit: addresses out, next-hop routes in for the same prefixes"
must_fail nh-bad "next-hop"
owned "after the failed commit"

section "a failed commit: addresses out, discards in for the same prefixes"
must_fail disc-bad "discard"
owned "after the failed commit"

section "the same change without the failing part lands"
out=$(try nh) && pass "the commit is accepted" || fail "the commit is refused: $(printf '%s' "$out" | tail -1)"
sleep 0.5
route_is     "10.1.22.0/24 is the static route"       10.1.22.9      "static.*10\.1\.0\.2"
route_is     "2001:db8:22::/64 is the static route"   2001:db8:22::9 "static.*2001:db8:d::2"
expect_ping  "hostA reaches 10.1.22.9 by the static"  $T-a 10.1.22.9
expect_ping6 "hostA reaches 2001:db8:22::9 by the static" $T-a 2001:db8:22::9

section "and back, through a failed commit in the other direction"
conf "$RUNDIR/addr-bad.conf" "$BADGEO" "$ADDR" ""
must_fail addr-bad "addresses back"
route_is     "after the failed commit: 10.1.22.0/24 is still the static route" 10.1.22.9 "static.*10\.1\.0\.2"
expect_ping  "after the failed commit: hostA reaches 10.1.22.9"                $T-a 10.1.22.9
route_is     "after the failed commit: 10.1.77.1 is not a local address"       10.1.77.1 "static"
out=$(try addr) && pass "the commit without the failing part is accepted" || fail "the commit is refused: $(printf '%s' "$out" | tail -1)"
sleep 0.5
owned "after the addresses returned"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
