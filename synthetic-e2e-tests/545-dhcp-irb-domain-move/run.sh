#!/usr/bin/env bash
# 545 - An irb unit with a lease moves between bridge domains, each with its
# own DHCP server, and nothing is given back before a commit stands.
#
#               bd1: e545a -- eth0 192.0.2.1/24    [A] dnsmasq 192.0.2.50 to .60
#   [Teraplane] irb.10 (dhcp), the gateway of bd1 or bd2
#               bd2: e545c -- eth0 198.51.100.1/24 [B] dnsmasq 198.51.100.50 to .60
#
# What it holds Teraplane to:
#   - irb.10, the gateway of bd1, is bound by A;
#   - a commit that moves it to bd2 and then fails (a geoip database that is
#     not there fails the filter step, after the domain's) is undone: A sees
#     no DHCPRELEASE and keeps the lease, B sees no DISCOVER, and irb.10 goes
#     on with its address, which A's side still reaches;
#   - the same move, standing: A sees the DHCPRELEASE (it leaves by the gateway
#     after the gateway left bd1) and drops the lease, B leases irb.10 an
#     address of its own range, which B's side reaches and A's no longer;
#   - bd2's gateway and the unit's dhcp taken away in one commit (dhcp on a
#     unit no domain names is refused): B sees the DHCPRELEASE, which leaves
#     by the gateway after the gateway left bd2, and irb.10 has no client;
#   - with bd2's only member down, deleting dhcp sends nothing; the link back,
#     the RELEASE leaves.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e545
SOCK="$RUNDIR/$T.sock"
C=irb.10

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
load_commit() { rc "$SOCK" config load "$1" && rc "$SOCK" commit; }
addr() { local a; a=$(dhcp_field "$SOCK" $C address); echo "${a%/*}"; }

section "Topology"
nsadd $T-a
vlink ${T}a $T-a eth0
server $T-a A 192.0.2 || { finish; exit 1; }
nsadd $T-b
vlink ${T}c $T-b eth0
server $T-b B 198.51.100 || { finish; exit 1; }
conf() { # conf <l3-interface of bd1> <of bd2> <dhcp line of irb.10>
	cat <<EOT
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; bridge-domain bd1; }
    ${T}c { driver afpacket; bridge-domain bd2; }
    irb { unit 10 { $3 } }
}
bridge-domains {
    bd1 { $1 }
    bd2 { $2 }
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
nA=$(count A DHCPRELEASE); nB=$(count B DHCPDISCOVER)
conf "" "l3-interface irb.10;" "dhcp;" | sed "/hostname/a geoip { country-database /nonexistent/teraplane-test.mmdb; }" >"$RUNDIR/bad.conf"
expect_ok "config load: irb.10 the gateway of bd2, and a geoip database that is not there" rc "$SOCK" config load "$RUNDIR/bad.conf"
if out=$(rc "$SOCK" commit 2>&1); then fail "the commit stood: $out"; else pass "the commit fails: $(tail -1 <<<"$out")"; fi
rc "$SOCK" discard >/dev/null
sleep 2
[ "$(count A DHCPRELEASE)" = "$nA" ] && pass "A saw no DHCPRELEASE" || fail "A saw a DHCPRELEASE: $(grep 'DHCPRELEASE(' "$RUNDIR/A.log" | tail -1)"
[ "$(count B DHCPDISCOVER)" = "$nB" ] && pass "B saw no DHCPDISCOVER" || fail "B saw a DHCPDISCOVER"
expect_ok "A still has the lease of $A" leases A "$A"
expect_ok "$C is still bound" dhcp_is "$SOCK" $C bound
[ "$(addr)" = "$A" ] && pass "to $A" || fail "$C has [$(addr)], had $A"
ip -n $T-a neigh flush dev eth0
expect_ping "A's side still reaches $A" $T-a "$A"

section "moved to bd2, standing: given back to A, leased by B"
nA=$(count A DHCPRELEASE)
conf "" "l3-interface irb.10;" "dhcp;" >"$RUNDIR/move.conf"
expect_ok "config load + commit: irb.10 the gateway of bd2" load_commit "$RUNDIR/move.conf"
expect_eventually "A saw the DHCPRELEASE of $A" 5 more A DHCPRELEASE "$nA"
expect_fail "A has no lease of $A" leases A "$A"
B=""
got_b() { B=$(addr); dhcp_is "$SOCK" $C bound && case "$B" in 198.51.100.*) true ;; *) false ;; esac; }
expect_eventually "$C is bound again, by B" 30 got_b
B=$(addr)
pass "$C has $B"
expect_ping "B's side reaches $B" $T-b "$B"
expect_noping "A's side no longer reaches $A" $T-a "$A"

section "bd2's gateway and the unit's dhcp taken away: given back to B"
nB=$(count B DHCPRELEASE)
conf "" "" "" >"$RUNDIR/unbound.conf"
expect_ok "config load + commit: no gateway, no dhcp" load_commit "$RUNDIR/unbound.conf"
expect_eventually "B saw the DHCPRELEASE of $B" 5 more B DHCPRELEASE "$nB"
expect_fail "B has no lease of $B" leases B "$B"
expect_show "show dhcp has no client" "$SOCK" "no dhcp clients" -- show dhcp

section "the RELEASE waits for bd2's link"
expect_ok "config load + commit: irb.10 the gateway of bd2 with dhcp again" load_commit "$RUNDIR/move.conf"
expect_eventually "$C is bound by B" 30 got_b
B=$(addr)
expect_ping "B's side reaches $B (and the router knows B's MAC)" $T-b "$B"
nB=$(count B DHCPRELEASE)
ip -n $T-b link set eth0 down
sleep 1
conf "" "l3-interface irb.10;" "" >"$RUNDIR/nodhcp.conf"
expect_ok "config load + commit: dhcp deleted, with bd2's link down" load_commit "$RUNDIR/nodhcp.conf"
sleep 2
[ "$(count B DHCPRELEASE)" = "$nB" ] && pass "nothing reached B" || fail "B saw a DHCPRELEASE with the link down"
ip -n $T-b link set eth0 up
expect_eventually "the link back: B saw the DHCPRELEASE of $B" 12 more B DHCPRELEASE "$nB"
expect_fail "B has no lease of $B" leases B "$B"
finish
