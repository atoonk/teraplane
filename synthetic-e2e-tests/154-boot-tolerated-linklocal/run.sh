#!/usr/bin/env bash
# 154 — configs an earlier release accepted must still BOOT. A link-local static next hop,
# static neighbor or BGP peer names a link rather than a host, so a commit refuses all four.
# Boot cannot: the config is already on disk, the daemon is restarted by its unit, and exiting
# takes every interface, route and session down over one dead object. So boot warns and starts
# -- and the object must then be INERT, not merely unprogrammed-in-one-place: a link-local
# next hop that falls through to whatever route covers ::/0 sends traffic the operator scoped
# to a private link out the internet-facing path instead.
#
#   hostA 2001:db8:a::10 ─ e154a teraplane (2001:db8:a::1), default route via 2001:db8:a::10
source "$(dirname "$0")/../lib/common.sh"
T=e154

section "Topology"
nsadd $T-a
vlink ${T}a $T-a eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad

# base <extra-routing-stanzas>
conf() {
	cat >"$RUNDIR/$1.conf" <<EOF
system { hostname $T$1; }
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; address fe80::1/64; }
}
routing {
$2
}
EOF
}

section "a link-local static NEXT HOP boots, and does not quietly take the default path"
conf route '    table main {
        route ::/0 { next-hop 2001:db8:a::10; }
        route 2001:db8:99::/48 { next-hop fe80::5; }
    }'
if start_teraplane "$RUNDIR/route.conf" "$RUNDIR/route.sock"; then
	pass "the daemon started with a link-local next hop in its config file"
	grep -q "link-local" "$RUNDIR/route.sock.log" && pass "the boot log says which object was refused" || fail "no warning names the link-local next hop"
	# The oracle is the NEXT HOP the route resolved to, not its presence: with a
	# covering ::/0 the RIB used to hand it the default's next hop, which is the
	# opposite of what the operator wrote.
	got=$(rc "$RUNDIR/route.sock" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="2001:db8:99::/48"{print $2}')
	case "$got" in
	"") pass "2001:db8:99::/48 is not installed (the link-local next hop resolved to nothing)";;
	*)  fail "2001:db8:99::/48 installed via [$got] -- the scoped route took another path";;
	esac
	expect_show "the default route itself is unaffected" "$RUNDIR/route.sock" "::/0" -- show routes
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null || true
else
	fail "the daemon exited on a config an earlier release accepted (link-local next hop)"
fi

section "a link-local static NEIGHBOR boots (the runner must tolerate what boot tolerated)"
conf nbr '    table main { }
    neighbor fe80::5 02:00:00:00:00:05;'
if start_teraplane "$RUNDIR/nbr.conf" "$RUNDIR/nbr.sock"; then
	pass "the daemon started with a link-local static neighbor in its config file"
	grep -q "link-local" "$RUNDIR/nbr.sock.log" && pass "the boot log says which object was refused" || fail "no warning names the link-local neighbor"
	rc "$RUNDIR/nbr.sock" show neighbors >/dev/null 2>&1 && pass "the management API is up (the box is usable)" || fail "the API never came up"
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null || true
else
	fail "the daemon EXITED on a link-local static neighbor -- boot said 'starting anyway' and then did not"
fi

section "a link-local BGP neighbor boots"
conf bgp '    table main { }
    bgp { local-as 65001; router-id 10.0.0.1; neighbor fe80::2 { peer-as 65002; } }'
if start_teraplane "$RUNDIR/bgp.conf" "$RUNDIR/bgp.sock"; then
	pass "the daemon started with a link-local BGP neighbor in its config file"
	grep -q "link-local peering is not supported" "$RUNDIR/bgp.sock.log" && pass "the boot log explains the peer" || fail "no warning names the link-local peer"
	SOCK="$RUNDIR/bgp.sock"
	section "and a COMMIT still refuses every one of them"
	# The candidate still carries the tolerated peer, so the refusal names
	# whichever problem sorts first; what matters is that a commit refuses,
	# and says link-local, where boot went ahead. (Which message belongs to
	# which object is pinned by the config unit tests.)
	rc "$SOCK" set routing table main route 2001:db8:99::/48 next-hop fe80::5 >/dev/null 2>&1
	out=$(rc "$SOCK" commit -comment "ll-next-hop" 2>&1)
	case "$out" in *"link-local"*) pass "a commit refuses what boot tolerated ($(echo "$out" | head -1 | cut -c1-60)...)";; *) fail "commit accepted a link-local next hop: $(echo "$out" | head -1)";; esac
	kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null || true
else
	fail "the daemon exited on a link-local BGP neighbor"
fi

finish
