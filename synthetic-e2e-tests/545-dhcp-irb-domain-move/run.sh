#!/usr/bin/env bash
# 545 - An irb unit with a lease moves between bridge domains, each with its
# own DHCP server. Nothing is given back before a commit stands, a lease is
# used only on the LAN it came from, and it is given back there, once.
#
#               bd1: e545a -- eth0 192.0.2.1/24    [A] dnsmasq 192.0.2.50 to .60
#   [Teraplane] irb.10 (dhcp), the gateway of bd1 or bd2
#               bd2: e545c -- eth0 198.51.100.1/24 [B] dnsmasq 198.51.100.50 to .60
#               e545z -- eth0 [Z] (a port that comes and goes: a port restart)
#
# What it holds Teraplane to:
#   - irb.10, the gateway of bd1, is bound by A;
#   - a commit that moves it to bd2 and then fails (a geoip database that is
#     not there fails the filter step, after the domain's) is undone: A sees
#     no DHCPRELEASE and keeps the lease, B sees no DISCOVER, and irb.10 goes
#     on with its address, which A's side still reaches;
#   - the same move, standing: A sees one DHCPRELEASE (out of e545a, the
#     gateway having left bd1) and drops the lease, B leases irb.10 an address
#     of its own range, which B's side reaches and A's no longer;
#   - bd2's gateway and the unit's dhcp taken away in one commit (dhcp on a
#     unit no domain names is refused): B sees one DHCPRELEASE, and irb.10 has
#     no client;
#   - with bd2's only member down, deleting dhcp sends nothing; the link back,
#     the RELEASE leaves, once;
#   - the move to bd1 in a commit that restarts the ports, both domains with
#     one gateway MAC: B's lease is not used on A's LAN; B sees one RELEASE and
#     A leases irb.10 an address, with A's default route; and back to bd2 with
#     another restart and two MACs: A sees its RELEASE, B none of it;
#   - bd2's member leaves the domain, irb.10 still its gateway: B sees one
#     RELEASE (out of e545c, routed now), and irb.10 has no lease;
#   - bd2 deleted, e545c a routed port again, with the unit's dhcp: B sees one
#     RELEASE;
#   - a static address on irb.10 lives through the failed move: A's side
#     still reaches it.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-400}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e545
SOCK="$RUNDIR/$T.sock"
C=irb.10
MAC=02:00:00:00:54:5a

# server <ns> <name> <network prefix, three octets> : a dnsmasq on eth0 of
# <ns>, .1 of the network, leasing .50 to .60 for two minutes, with its log
# and lease file under <name>.
server() {
	ip -n "$1" addr add "$3.1/24" dev eth0
	ip -n "$1" link set eth0 up
	: >"$RUNDIR/$2.log"
	ip netns exec "$1" /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
		--interface=eth0 --bind-interfaces --dhcp-authoritative \
		--dhcp-range="$3.50,$3.60,255.255.255.0,2m" --dhcp-option=option:router,"$3.1" \
		--dhcp-leasefile="$RUNDIR/$2.leases" --pid-file="$RUNDIR/$2.pid" \
		--log-dhcp --log-facility="$RUNDIR/$2.log" >"$RUNDIR/$2.out" 2>&1 &
	_PIDS+=("$!")
	wait_for 5 grep -q "DHCP, IP range" "$RUNDIR/$2.log" || { fail "dnsmasq $2 did not start: $(tail -3 "$RUNDIR/$2.out")"; return 1; }
}
count() { grep -c "$2(" "$RUNDIR/$1.log"; }  # count <server> <DHCPRELEASE|DHCPDISCOVER|DHCPACK>
leases() { grep -q " $2 " "$RUNDIR/$1.leases" 2>/dev/null; }  # leases <server> <address>
more() { [ "$(count "$1" "$2")" -gt "$3" ]; }
# wire <server> : how many DHCP RELEASEs the capture on the server's link
# has, whoever they are for: a server ignores one for another server, which
# its log then does not show.
wire() { tcpdump -n -v -r "$RUNDIR/$1.pcap" 2>/dev/null | grep -c "DHCP-Message.*: Release"; }
other() { [ "$1" = A ] && echo B || echo A; }
# mark : the RELEASEs each server's link has carried so far (W_A, W_B), taken
# before the commit or link change a check is about: one taken after it could
# already count a RELEASE that went the wrong way.
mark() { W_A=$(wire A); W_B=$(wire B); }
# one_release <server> <count before> <address> : the server logs a
# DHCPRELEASE, it is the only one in 3 s, it is of <address>, and the other
# server's link carried none since the last mark.
one_release() {
	local n o w
	o=$(other "$1"); w=$(eval echo "\$W_$o")
	expect_eventually "$1 saw a DHCPRELEASE" 12 more "$1" DHCPRELEASE "$2" || return
	sleep 3
	n=$(count "$1" DHCPRELEASE)
	[ "$n" = $(($2 + 1)) ] && pass "only one" || fail "$1 saw $((n - $2)) DHCPRELEASEs: $(grep 'DHCPRELEASE(' "$RUNDIR/$1.log" | tail -$((n - $2)))"
	grep 'DHCPRELEASE(' "$RUNDIR/$1.log" | tail -1 | grep -q " $3 " && pass "of $3" || fail "of another address: $(grep 'DHCPRELEASE(' "$RUNDIR/$1.log" | tail -1)"
	expect_fail "$1 has no lease of $3" leases "$1" "$3"
	[ "$(wire "$o")" = "$w" ] && pass "$o's link carried no RELEASE" || fail "$o's link carried a RELEASE: $(tcpdump -n -v -r "$RUNDIR/$o.pcap" 2>/dev/null | grep -B12 "DHCP-Message.*: Release" | grep -E "Client-IP|Server-ID" | tail -2 | tr -s ' ')"
}
no_release() { # no_release <server> <count before> [<wire count before>]
	[ "$(count "$1" DHCPRELEASE)" = "$2" ] && pass "$1 saw no DHCPRELEASE" || fail "$1 saw a DHCPRELEASE: $(grep 'DHCPRELEASE(' "$RUNDIR/$1.log" | tail -1)"
	[ -z "${3:-}" ] || { [ "$(wire "$1")" = "$3" ] && pass "$1's link carried none" || fail "$1's link carried a RELEASE"; }
}
load_commit() { rc "$SOCK" config load "$1" && rc "$SOCK" commit; }
addr() { local a; a=$(dhcp_field "$SOCK" $C address); echo "${a%/*}"; }
bound_in() { # bound_in <three octets> : irb.10 is bound, to an address of that network
	local a; a=$(addr)
	dhcp_is "$SOCK" $C bound && case "$a" in "$1".*) true ;; *) false ;; esac
}

section "Topology"
nsadd $T-a
vlink ${T}a $T-a eth0
server $T-a A 192.0.2 || { finish; exit 1; }
nsadd $T-b
vlink ${T}c $T-b eth0
server $T-b B 198.51.100 || { finish; exit 1; }
for x in a:A b:B; do # everything to a server port on each server's link
	ip netns exec $T-${x%:*} tcpdump -U -n -i eth0 -w "$RUNDIR/${x#*:}.pcap" "udp dst port 67" 2>/dev/null &
	_PIDS+=("$!")
done
nsadd $T-z
vlink ${T}z $T-z eth0
# conf <l3-interface of bd1> <of bd2> <irb.10's statements>, and from the
# environment: M1, M2 the domains' mac statements; Z a port statement; CM the
# member statement of e545c; BD2 the whole of bd2 (default: present).
conf() {
	local cm="${CM-bridge-domain bd2;}" bd2=""
	[ "${BD2-yes}" = yes ] && bd2="bd2 { $2 ${M2:-} }"
	cat <<EOT
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; bridge-domain bd1; }
    ${T}c { driver afpacket; $cm }
    ${Z:-}
    irb { unit 10 { $3 } }
}
bridge-domains {
    bd1 { $1 ${M1:-} }
    $bd2
}
routing { table main { } }
EOT
}
conf "l3-interface irb.10;" "" "dhcp;" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "bound on bd1, by A"
expect_eventually "$C is bound" 30 dhcp_is "$SOCK" $C bound
A=$(addr)
case "$A" in 192.0.2.*) pass "$C has $A, from A" ;; *) fail "$C has [$A], want one of A's" ;; esac
expect_ping "A's side reaches $A" $T-a "$A"

section "moved to bd2 in a commit that fails: undone, nothing given back or asked"
nA=$(count A DHCPRELEASE); nB=$(count B DHCPDISCOVER); wA=$(wire A); wB=$(wire B)
conf "" "l3-interface irb.10;" "dhcp;" | sed "/hostname/a geoip { country-database /nonexistent/teraplane-test.mmdb; }" >"$RUNDIR/bad.conf"
expect_ok "config load: irb.10 the gateway of bd2, and a geoip database that is not there" rc "$SOCK" config load "$RUNDIR/bad.conf"
if out=$(rc "$SOCK" commit 2>&1); then fail "the commit stood: $out"
elif grep -q "teraplane-test.mmdb" <<<"$out"; then pass "the commit fails at the geoip database"
else fail "the commit failed, of something else: $out"; fi
rc "$SOCK" discard >/dev/null
sleep 2
no_release A "$nA" "$wA"
[ "$(wire B)" = "$wB" ] && pass "B's link carried no RELEASE" || fail "B's link carried a RELEASE"
[ "$(count B DHCPDISCOVER)" = "$nB" ] && pass "B saw no DHCPDISCOVER" || fail "B saw a DHCPDISCOVER"
expect_ok "A still has the lease of $A" leases A "$A"
expect_ok "$C is still bound" dhcp_is "$SOCK" $C bound
[ "$(addr)" = "$A" ] && pass "to $A" || fail "$C has [$(addr)], had $A"
ip -n $T-a neigh flush dev eth0
expect_ping "A's side still reaches $A" $T-a "$A"

section "moved to bd2, standing: given back to A, leased by B"
nA=$(count A DHCPRELEASE)
mark
conf "" "l3-interface irb.10;" "dhcp;" >"$RUNDIR/move.conf"
expect_ok "config load + commit: irb.10 the gateway of bd2" load_commit "$RUNDIR/move.conf"
one_release A "$nA" "$A"
expect_eventually "$C is bound again, by B" 30 bound_in 198.51.100
B=$(addr)
pass "$C has $B"
expect_ping "B's side reaches $B" $T-b "$B"
expect_noping "A's side no longer reaches $A" $T-a "$A"

section "bd2's gateway and the unit's dhcp taken away: given back to B"
nB=$(count B DHCPRELEASE)
mark
conf "" "" "" >"$RUNDIR/unbound.conf"
expect_ok "config load + commit: no gateway, no dhcp" load_commit "$RUNDIR/unbound.conf"
one_release B "$nB" "$B"
expect_show "show dhcp has no client" "$SOCK" "no dhcp clients" -- show dhcp

section "the RELEASE waits for bd2's link"
expect_ok "config load + commit: irb.10 the gateway of bd2 with dhcp again" load_commit "$RUNDIR/move.conf"
expect_eventually "$C is bound by B" 30 bound_in 198.51.100
B=$(addr)
expect_ping "B's side reaches $B (and the router knows B's MAC)" $T-b "$B"
nB=$(count B DHCPRELEASE)
mark
ip -n $T-b link set eth0 down
sleep 1
conf "" "l3-interface irb.10;" "" >"$RUNDIR/nodhcp.conf"
expect_ok "config load + commit: dhcp deleted, with bd2's link down" load_commit "$RUNDIR/nodhcp.conf"
sleep 2
no_release B "$nB"
ip -n $T-b link set eth0 up
one_release B "$nB" "$B"

section "to bd1 with a port restart, one gateway MAC on both domains: B's lease stays on B's LAN"
export M1="mac $MAC;" M2="mac $MAC;"
conf "" "l3-interface irb.10;" "dhcp;" >"$RUNDIR/samemac.conf"
expect_ok "config load + commit: both domains $MAC, irb.10 the gateway of bd2 with dhcp" load_commit "$RUNDIR/samemac.conf"
expect_eventually "$C is bound by B" 30 bound_in 198.51.100
B=$(addr)
nA=$(count A DHCPRELEASE); nB=$(count B DHCPRELEASE)
mark
Z="${T}z { driver afpacket; }" conf "l3-interface irb.10;" "" "dhcp;" >"$RUNDIR/restart1.conf"
expect_ok "config load + commit: irb.10 the gateway of bd1, and port ${T}z (a port restart)" load_commit "$RUNDIR/restart1.conf"
one_release B "$nB" "$B"
expect_eventually "$C is bound by A" 40 bound_in 192.0.2
A=$(addr)
pass "$C has $A"
expect_show "the default route is A's" "$SOCK" "192\.0\.2\.1" -- show rib
expect_noshow "and nothing of B's network" "$SOCK" "198\.51\.100\." -- show rib
ip -n $T-a neigh flush dev eth0 # it knew irb.10 by bd1's MAC before this section set one for both
expect_ping "A's side reaches $A" $T-a "$A"
no_release A "$nA"

section "to bd2 with a port restart, two gateway MACs: A's lease is given back on A's LAN"
nA=$(count A DHCPRELEASE); nB=$(count B DHCPRELEASE)
mark
export M1="" M2=""
expect_ok "config load + commit: irb.10 the gateway of bd2, port ${T}z gone (a port restart)" load_commit "$RUNDIR/move.conf"
one_release A "$nA" "$A"
expect_eventually "$C is bound by B" 40 bound_in 198.51.100
B=$(addr)
no_release B "$nB"

section "bd2's member leaves the domain, irb.10 still its gateway: given back to B"
nB=$(count B DHCPRELEASE)
mark
CM="" conf "" "l3-interface irb.10;" "dhcp;" >"$RUNDIR/nomember.conf"
expect_ok "config load + commit: ${T}c a routed port" load_commit "$RUNDIR/nomember.conf"
one_release B "$nB" "$B"
expect_fail "$C is not bound" dhcp_is "$SOCK" $C bound

section "bd2 deleted, ${T}c a routed port again, with the unit's dhcp: given back to B"
expect_ok "config load + commit: ${T}c in bd2 again" load_commit "$RUNDIR/move.conf"
expect_eventually "$C is bound by B" 30 bound_in 198.51.100
B=$(addr)
nB=$(count B DHCPRELEASE)
mark
CM="" BD2="" conf "" "" "" >"$RUNDIR/nobd2.conf"
expect_ok "config load + commit: no bd2, no dhcp" load_commit "$RUNDIR/nobd2.conf"
one_release B "$nB" "$B"
expect_show "show dhcp has no client" "$SOCK" "no dhcp clients" -- show dhcp

section "a static address lives through the failed move"
conf "l3-interface irb.10;" "" "address 192.0.2.120/24;" >"$RUNDIR/static.conf"
expect_ok "config load + commit: irb.10 192.0.2.120/24, the gateway of bd1" load_commit "$RUNDIR/static.conf"
expect_ping "A's side reaches 192.0.2.120" $T-a 192.0.2.120
conf "" "l3-interface irb.10;" "address 192.0.2.120/24;" | sed "/hostname/a geoip { country-database /nonexistent/teraplane-test.mmdb; }" >"$RUNDIR/badstatic.conf"
expect_ok "config load: the move to bd2, and the missing geoip database" rc "$SOCK" config load "$RUNDIR/badstatic.conf"
if out=$(rc "$SOCK" commit 2>&1); then fail "the commit stood: $out"
elif grep -q "teraplane-test.mmdb" <<<"$out"; then pass "the commit fails at the geoip database"
else fail "the commit failed, of something else: $out"; fi
rc "$SOCK" discard >/dev/null
expect_show "show routes has 192.0.2.120/32" "$SOCK" "192\.0\.2\.120/32" -- show routes
expect_show "and 192.0.2.0/24" "$SOCK" "192\.0\.2\.0/24" -- show routes
ip -n $T-a neigh flush dev eth0
expect_ping "A's side still reaches 192.0.2.120" $T-a 192.0.2.120
finish
