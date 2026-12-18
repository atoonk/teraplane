#!/usr/bin/env bash
# 543 - a DHCP client identifier is moved from one port to another while a
# DHCPRELEASE of the first port waits for its link: the server's lease, which
# the second port holds by then, is not released.
#
#                                       e543w ==== eth0 ┐
#   LAN host 10.0.1.10 -- e543l [Teraplane]             ├ br0 192.0.2.1/24 [peer]
#                        10.0.1.1/24    e543a ==== eth1 ┘ dnsmasq, 192.0.2.50 to .60, 2 min
#
# A server knows a client by its client identifier (option 61) when it sends
# one, not by its MAC or its port. With the same identifier on a second port
# the server gives the same address, as one lease. A RELEASE still waiting
# for the first port's link names that lease.
#
# What it holds Teraplane to:
#   - `dhcp` with a client identifier is deleted from e543w, whose link is
#     down, and set on e543a in one commit: e543a is bound to the same
#     address;
#   - e543w's link comes back: no DHCPRELEASE reaches the server, its lease
#     file still has the address, and the peer still pings it;
#   - the identifier moved back the same way, and `dhcp` then deleted from
#     the port that holds the lease: the server sees one DHCPRELEASE, and
#     none for a lease it no longer has, also after the other link is back.
#   - the identifier on both ports at once, and `dhcp` deleted from the one
#     that uses the address: no DHCPRELEASE, the other port goes on with the
#     lease; deleted from that one too, the server sees the one RELEASE.
#   - on both ports and deleted from both with both links down: nothing is
#     sent, and whichever link comes back first sends the one RELEASE (each
#     order once); the second link back sends none;
#   - on both ports and stopped with one link down: the RELEASE leaves by the
#     port that is up.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e543
SOCK="$RUNDIR/$T.sock"
ID=01:52:54:00:12:34:56

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
vlink ${T}w $T-p eth0
vlink ${T}a $T-p eth1
ip -n $T-p link add br0 type bridge forward_delay 0
for p in eth0 eth1; do ip -n $T-p link set $p master br0; done
ip -n $T-p link set br0 up
peer_up $T-p br0
dnsmasq_start $T-p br0 || exit 1
cat >"$RUNDIR/teraplane.conf" <<END
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; }
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}w { driver afpacket; dhcp { client-id $ID; } }
}
routing { table main { } }
END
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || exit 1

releases() { grep -c "DHCPRELEASE(" "$DNSMASQ_LOG"; }
one_release() { [ "$(releases)" = 1 ]; }
two_releases() { [ "$(releases)" = 2 ]; }
leased() { grep -q " $A " "$RUNDIR/dnsmasq.leases"; }
# move <from> <its peer port> <to> : <from>'s link goes down, and one commit
# takes `dhcp` from it and gives <to> the same client identifier.
move() {
	ip -n $T-p link set "$2" down
	sleep 0.3
	rc "$SOCK" delete interfaces "$1" dhcp
	rc "$SOCK" set interfaces "$3" dhcp client-id $ID
	rc "$SOCK" commit
}

section "the lease"
expect_eventually "${T}w is bound" 30 dhcp_is "$SOCK" ${T}w bound
A=$(dhcp_field "$SOCK" ${T}w address); A=${A%/*}
expect_ping "the peer pings $A (and the router knows the server's MAC)" $T-p "$A"
expect_ok "the server has a lease of $A" leased

section "the identifier moves to e543a while e543w's link is down"
expect_ok "the commit is applied" move ${T}w eth0 ${T}a
expect_eventually "${T}a is bound" 12 dhcp_is "$SOCK" ${T}a bound
B=$(dhcp_field "$SOCK" ${T}a address)
[ "${B%/*}" = "$A" ] && pass "${T}a has the same address, $A" || fail "${T}a has $B, not $A: the server did not take it for the same client"
[ "$(releases)" = 0 ] && pass "no DHCPRELEASE has left" || fail "a DHCPRELEASE left with the link down"
ip -n $T-p link set eth0 up
sleep 3
[ "$(releases)" = 0 ] && pass "the link is back: still no DHCPRELEASE" || fail "the release that waited was sent: $(grep 'DHCPRELEASE(' "$DNSMASQ_LOG")"
expect_ok "the server still has the lease of $A" leased
expect_ok "${T}a is still bound" dhcp_is "$SOCK" ${T}a bound
expect_ping "the peer pings $A" $T-p "$A"

section "back to e543w, and deleted there"
expect_ok "the commit is applied" move ${T}a eth1 ${T}w
expect_eventually "${T}w is bound" 12 dhcp_is "$SOCK" ${T}w bound
B=$(dhcp_field "$SOCK" ${T}w address)
[ "${B%/*}" = "$A" ] && pass "${T}w has the same address, $A" || fail "${T}w has $B, not $A"
expect_ping "the peer pings $A" $T-p "$A"
expect_ok "dhcp is deleted from ${T}w" set_commit "$SOCK" delete interfaces ${T}w dhcp
expect_eventually "the server saw the DHCPRELEASE" 5 one_release
ip -n $T-p link set eth1 up
sleep 3
[ "$(releases)" = 1 ] && pass "one DHCPRELEASE in all" || fail "$(releases) DHCPRELEASEs for one lease"
grep -q "unknown lease" "$DNSMASQ_LOG" && fail "a DHCPRELEASE for a lease the server no longer had" || pass "none for a lease the server no longer had"
expect_fail "the server has no lease of $A" leased

section "the identifier on both ports at once, then deleted from one"
# One after the other: asked by two at once, a server may give two addresses
# and keep the last.
expect_ok "the identifier is set on ${T}w" set_commit "$SOCK" set interfaces ${T}w dhcp client-id $ID
expect_eventually "${T}w is bound" 30 dhcp_is "$SOCK" ${T}w bound
expect_ok "and on ${T}a as well" set_commit "$SOCK" set interfaces ${T}a dhcp client-id $ID
expect_eventually "${T}a has a lease" 30 dhcp_is "$SOCK" ${T}a bound
A=$(dhcp_field "$SOCK" ${T}w address); A=${A%/*}
B=$(dhcp_field "$SOCK" ${T}a address)
[ "${B%/*}" = "$A" ] && pass "the server gave both $A: one lease" || fail "${T}w has $A and ${T}a has $B"
expect_ping "the peer pings $A" $T-p "$A"
expect_ok "dhcp is deleted from ${T}w" set_commit "$SOCK" delete interfaces ${T}w dhcp
sleep 3
[ "$(releases)" = 1 ] && pass "no DHCPRELEASE: ${T}a holds the lease" || fail "the lease ${T}a holds was released: $(grep 'DHCPRELEASE(' "$DNSMASQ_LOG" | tail -1)"
expect_ok "the server still has the lease of $A" leased
expect_ping "the peer pings $A, now on ${T}a" $T-p "$A"
expect_ok "dhcp is deleted from ${T}a" set_commit "$SOCK" delete interfaces ${T}a dhcp
expect_eventually "the server saw one more DHCPRELEASE" 5 two_releases
expect_fail "the server has no lease of $A" leased

# both_up: the identifier on both ports, one after the other, and the lease
# reachable from the server's side. Sets A and N (the RELEASEs so far).
both_up() {
	expect_ok "the identifier is set on ${T}w" set_commit "$SOCK" set interfaces ${T}w dhcp client-id $ID
	expect_eventually "${T}w is bound" 30 dhcp_is "$SOCK" ${T}w bound
	expect_ok "and on ${T}a" set_commit "$SOCK" set interfaces ${T}a dhcp client-id $ID
	expect_eventually "${T}a has a lease" 30 dhcp_is "$SOCK" ${T}a bound
	A=$(dhcp_field "$SOCK" ${T}a address); A=${A%/*}
	expect_ping "the peer pings $A" $T-p "$A"
	N=$(releases)
}
more() { [ "$(releases)" -gt "$N" ]; }
# Both deleted in one commit with both links down: each port's RELEASE waits,
# and whichever link comes back first sends the one RELEASE.
for first in eth0 eth1; do
	other=eth1; [ $first = eth1 ] && other=eth0
	section "on both ports, deleted from both with both links down; $first's link back first"
	both_up
	ip -n $T-p link set eth0 down; ip -n $T-p link set eth1 down
	sleep 0.4
	rc "$SOCK" delete interfaces ${T}w dhcp
	rc "$SOCK" delete interfaces ${T}a dhcp
	expect_ok "the commit is applied" rc "$SOCK" commit
	sleep 2
	[ "$(releases)" = "$N" ] && pass "no DHCPRELEASE with both links down" || fail "a DHCPRELEASE left with both links down"
	ip -n $T-p link set $first up
	expect_eventually "$first back: the server saw the DHCPRELEASE" 8 more
	expect_fail "the server has no lease of $A" leased
	ip -n $T-p link set $other up
	sleep 3
	[ "$(releases)" = $((N + 1)) ] && pass "$other back too: one DHCPRELEASE in all" || fail "$(( $(releases) - N )) DHCPRELEASEs for one lease"
done

section "on both ports, stopped with SIGTERM while the unused port's link is down"
both_up
ip -n $T-p link set eth1 down
sleep 0.4
kill -TERM "$LASTPID" 2>/dev/null
wait_for 10 bash -c "! kill -0 $LASTPID 2>/dev/null" && pass "teraplane exited" || fail "teraplane did not exit in 10 s"
expect_eventually "the server saw the DHCPRELEASE, by ${T}w" 5 more
sleep 1
[ "$(releases)" = $((N + 1)) ] && pass "one DHCPRELEASE" || fail "$(( $(releases) - N )) DHCPRELEASEs for one lease"
expect_fail "the server has no lease of $A" leased
finish
