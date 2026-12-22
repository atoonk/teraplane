#!/usr/bin/env bash
# 574 - A port with `dhcp` and `linux-cp`: the lease is on the twin.
#
#   LAN host 10.0.1.10 -- e574l 10.0.1.1/24 [Teraplane, in e574-r] e574w (dhcp, linux-cp on) -- eth0 192.0.2.1/24 [peer]
#                                                                                              dnsmasq, 192.0.2.50 to .60, 2 min
#                                                                                              server 198.51.100.10 (a dummy)
#
# Teraplane runs in a namespace of its own, so the kernel it mirrors into has
# no default route but the one it is given, and `ip route get` in that
# namespace is what a process of the host would get.
#
# What it holds Teraplane to:
#   - the lease is on the twin, lcp-e574w: `ip addr` has the leased address,
#     `ip route` has its network (proto kernel) and a default route through
#     the leased router, proto dhcp, metric 254;
#   - that default route is not imported back: `show rib` has 0.0.0.0/0 from
#     dhcp at distance 254 and none from lcp, `show routes` has it from dhcp and
#     `show route` to the server selects dhcp, at the start and again after the
#     twin's link went down and up and after the twin was rebuilt;
#   - a default route with a lower metric that an operator puts on the twin
#     stays, through a commit and a re-check of the lease, beside the lease's
#     own at metric 254; it is imported as the operator's, and when it is
#     deleted the lease's is the one left, in the kernel and in the RIB;
#   - a ping started in the router's kernel leaves by the WAN, from the leased
#     address; the peer pings the leased address (the kernel answers its ARP);
#     a host on the LAN reaches the server through the dataplane;
#   - a server that moves the client to another address at the renewal: the
#     twin holds the new address only, and the default route is still there;
#   - `no-default-route` by commit takes the default route off the twin and
#     leaves the address; deleting it brings the route back;
#   - an address deleted from the twin by hand comes back at the next commit,
#     with the default route the kernel dropped with it; a link down and up
#     gets the default route back with no commit;
#   - a commit that restarts the ports and rebuilds the twin keeps the lease:
#     no DHCPRELEASE, no DHCPDISCOVER, and the new twin has the address and
#     the default route; a port restart that fails with dhcp deleted in it is
#     undone, with the twin as it was;
#   - `deactivate interfaces e574w` takes the twin away and its lease with it,
#     `activate` brings a twin with a lease back; a commit-confirmed that deleted dhcp and expires
#     puts the lease back on the twin;
#   - `delete dhcp` by commit: a DHCPRELEASE, and the address and the default
#     route are off the twin; `delete linux-cp` takes the twin away and leaves
#     the lease in `show dhcp` and in the RIB; `linux-cp on` again puts the
#     lease on the new twin;
#   - a lease that runs out takes its address and route off the twin;
#   - a VLAN with dhcp and linux-cp: its twin (lcp-<port>.100) gets the leased
#     address and its network (the default route stays with the first twin);
#   - the daemon killed: the twin, and with it the address and the route, is gone.
#
# Known limits:
#   - a default route taken off the twin by hand (`ip route del`) is put back at
#     the next commit or lease event, not at once: the kernel's notification of
#     it is the daemons' and is not watched for the lease;
#   - a DHCP client of the kernel on the twin gets no answer: the dataplane
#     takes every reply for the port's MAC;
#   - the host's own traffic leaves by the twin and does not go through the
#     dataplane's NAT.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-560}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e574
R=$T-r P=$T-p H=$T-h
W=${T}w TW=lcp-${T}w
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $R; nsadd $P; nsadd $H
# rlink <ifname in the router> <peer ns> <peer ifname>
rlink() {
	ip link add "$1" type veth peer name "$3" netns "$2"
	ip link set "$1" netns $R
	ip -n $R link set "$1" up
	ip -n $2 link set "$3" up
	ip netns exec $R ethtool -K "$1" tx off rx off >/dev/null 2>&1
	ip netns exec "$2" ethtool -K "$3" tx off rx off >/dev/null 2>&1
	# The port's own kernel side is quiet: the kernel speaks through the twin.
	ip netns exec $R sysctl -qw "net.ipv4.conf.$1.forwarding=0" "net.ipv4.conf.$1.rp_filter=0" "net.ipv6.conf.$1.disable_ipv6=1"
	ip -n $R link set "$1" arp off
}
rlink ${T}l $H eth0
ip -n $H addr add 10.0.1.10/24 dev eth0
ip -n $H route add default via 10.0.1.1
rlink $W $P eth0
peer_up $P eth0
dnsmasq_start $P eth0 || { finish; exit 1; }
WMAC=$(ip -n $R -br link show $W | awk '{print $3}')
cat >"$RUNDIR/teraplane.conf" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    $W { driver afpacket; linux-cp on; dhcp; }
}
routing {
    table main {
    }
}
CONF
LASTLOG="$SOCK.log"
TERAPLANE_AFPACKET_KERNEL_DROP=1 ip netns exec $R "$TERAPLANE" -config "$RUNDIR/teraplane.conf" -socket "$SOCK" -state-dir "" -log-level info >"$LASTLOG" 2>&1 &
LASTPID=$!; _PIDS+=("$LASTPID")
wait_for 10 test -S "$SOCK" || { fail "teraplane start"; sed 's/^/    /' "$LASTLOG"; finish; exit 1; }
wait_for 10 ip -n $R link show $TW || { fail "no twin"; finish; exit 1; }

# The kernel of the router, as a process of the host sees it.
k() { ip netns exec $R "$@"; }
twin_addr() { k ip -4 -o addr show dev $TW 2>/dev/null | grep -q "inet $1 "; }
# The "is not there" checks need an answer first: an ip call that failed (no
# such twin, no such namespace) lists nothing either, and is not an answer.
twin_noaddr() { local o; o=$(k ip -4 -o addr show dev $TW 2>/dev/null) && ! grep -q "inet 192\.0\.2\." <<<"$o"; }
# twin_gone_or_noaddr is for a commit that takes the twin itself away (an
# interface that is deactivated has no twin): the twin is gone, or it is there
# with no leased address. Still an answer and not a broken call: the namespace
# must answer, and a twin that cannot be listed must be one ip says does not exist.
twin_gone_or_noaddr() {
	k ip link show lo >/dev/null 2>&1 || return 1
	local o
	if o=$(k ip -4 -o addr show dev $TW 2>&1); then
		! grep -q "inet 192\.0\.2\." <<<"$o"
	else
		grep -q "does not exist" <<<"$o"
	fi
}
# Every table, not only main: a twin in a VRF has its default route in the VRF's.
twin_default() { k ip -4 route show table all 2>/dev/null | grep -qE "^default via $1 dev $TW proto (dhcp|16) metric 254"; }
no_twin_default() { local o; o=$(k ip -4 route show table all 2>/dev/null) && ! grep -q "^default " <<<"$o"; }
bound() { dhcp_is "$SOCK" $W bound; }
twin_index() { k cat /sys/class/net/$TW/ifindex 2>/dev/null; }
releases() { grep -c "DHCPRELEASE(" "$DNSMASQ_LOG"; }
discovers() { grep -c "DHCPDISCOVER(" "$DNSMASQ_LOG"; }
rib_default_dhcp() { rc "$SOCK" show rib | grep -qE "^0\.0\.0\.0/0 +dhcp +254 "; }
# The "is not there" checks read the answer first: a teractl call that failed
# has no such line either, and is not an answer.
rib_no_lcp_default() { local o; o=$(rc "$SOCK" show rib 2>/dev/null) && [ -n "$o" ] && ! grep -qE "^0\.0\.0\.0/0 +lcp" <<<"$o"; }
rib_lcp_default() { rc "$SOCK" show rib | grep -qE "^0\.0\.0\.0/0 +lcp"; }
# The forwarding table's default, and what a lookup of the server selects: the
# lease's (dhcp), never a copy of it imported from the twin (lcp, lcp-static).
fib_default_dhcp() { rc "$SOCK" show routes | grep -E "^0\.0\.0\.0/0[[:space:]]" | grep -qE "[[:space:]]dhcp[[:space:]]"; }
fib_no_lcp_default() { local o; o=$(rc "$SOCK" show routes 2>/dev/null) && [ -n "$o" ] && ! grep -E "^0\.0\.0\.0/0[[:space:]]" <<<"$o" | grep -qE "[[:space:]]lcp(-static)?[[:space:]]"; }
lookup_dhcp() { rc "$SOCK" show route $SRV 2>&1 | grep -q "selected: dhcp "; }
# own_default_not_imported <when>: the three views agree that the default is the lease's own.
own_default_not_imported() {
	rib_no_lcp_default && fib_no_lcp_default && fib_default_dhcp && lookup_dhcp \
		&& pass "$1: the default is the lease's in show rib, show routes and show route $SRV, and none is imported" \
		|| fail "$1: rib [$(rc "$SOCK" show rib | grep '^0.0.0.0/0' | tr '\n' ';')] routes [$(rc "$SOCK" show routes | grep '^0.0.0.0/0' | tr '\n' ';')] lookup [$(rc "$SOCK" show route $SRV 2>&1 | grep selected)]"
}
# lease_here: bound, and the twin has the address and the default route
lease_here() {
	local a; a=$(dhcp_field "$SOCK" $W address)
	[ -n "$a" ] && bound && twin_addr "$a" && twin_default $DHCP_GW
}
srv_ping() { k ping -c2 -i0.3 -W2 $SRV >/dev/null 2>&1; }
# The two Info lines of the lease on a twin: what it holds for the lease
# changed (an address, the default route or its router), and something it held
# all along was written again (an address deleted by hand, a route the kernel
# flushed). A refused write and a failed read are warnings with another message.
lease_lines() { grep -cE "lcp: twin follows the dhcp lease|lcp: twin has what the dhcp lease gives again" "$LASTLOG"; }
# lease_lines_now sets w to the count so far, for a later "no line since". The
# log must be readable and have such a line already (the first lease wrote
# one): two counts of nothing are equal too, and would say nothing.
lease_lines_now() {
	w=$(lease_lines)
	[ -r "$LASTLOG" ] && [ "${w:-0}" -gt 0 ] 2>/dev/null \
		&& pass "the log has $w lines of the lease on the twin so far" \
		|| fail "no line of the lease on the twin can be counted in $LASTLOG (count [$w]): the comparison below would compare nothing"
}

DHCP_CAPDEV=eth0
dhcp_lease "$SOCK" $W
section "the lease is on the twin"
expect_eventually "lcp-$W holds $DHCP_ADDR" 10 twin_addr "$DHCP_ADDR"
expect_eventually "its kernel route to $DHCP_GW is proto dhcp, metric 254" 10 twin_default $DHCP_GW
k ip -4 route show | grep -q "^192\.0\.2\.0/24 dev $TW proto kernel" && pass "the leased network is proto kernel on the twin" || fail "no connected route on the twin: $(k ip -4 route show | tr '\n' ';')"
expect_eventually "show rib still has 0.0.0.0/0 from dhcp at 254" 5 rib_default_dhcp
sleep 1
rib_no_lcp_default && pass "and no 0.0.0.0/0 imported from the twin" || fail "the twin's default route came back as an lcp route: $(rc "$SOCK" show rib | grep '^0.0.0.0/0')"
own_default_not_imported "at the first lease"
k ip -4 route get $SRV | grep -q "dev $TW src $DHCP_A " && pass "a process of the host reaches $SRV from $DHCP_A through the twin" || fail "ip route get $SRV: $(k ip -4 route get $SRV | head -1)"
expect_ok "a ping from the host's kernel to $SRV, behind the WAN, is answered" srv_ping
expect_ok "the peer pings the leased address: the kernel answers its ARP" ip netns exec $P ping -c2 -W2 $DHCP_A
ip -n $P route replace 10.0.1.0/24 via $DHCP_A
expect_ok "a host on the LAN reaches $SRV through the dataplane" ip netns exec $H ping -c2 -W2 $SRV
expect_show "show interfaces says nothing new of $W" "$SOCK" "$W" -- show interfaces

section "an operator's default with a lower metric on the twin: both stay"
# The check of the lease's route reads the routes of protocol dhcp, so a
# default the kernel prefers does not hide it, and the lease's is not written
# again or taken away. The operator's is a route of the twin like any other:
# imported, and preferred in the RIB as it is in the kernel.
k_default() { k ip -4 route show table all 2>/dev/null | grep -qE "^default via $DHCP_GW dev $TW proto static metric 50"; }
k_defaults() { k ip -4 route show table all 2>/dev/null | grep -c "^default "; }
lease_lines_now
k ip route add default via $DHCP_GW dev $TW proto static metric 50
k_default && twin_default $DHCP_GW && [ "$(k_defaults)" = 2 ] && pass "the kernel has both defaults: metric 50 (static) and metric 254 (dhcp)" || fail "defaults: $(k ip -4 route show table all | grep '^default ' | tr '\n' ';')"
expect_eventually "the operator's default is imported" 10 rib_lcp_default
rib_default_dhcp && pass "and the lease's is still in the RIB, from dhcp at 254" || fail "rib: $(rc "$SOCK" show rib | grep '^0.0.0.0/0' | tr '\n' ';')"
# A commit checks every lease against the kernel and writes what is missing.
# One that leaves the leases alone: a static route. (Not the hostname: it is
# in the DHCP request, so a commit that changes it gives every lease back and
# asks again, and the address leaves the twin with the operator's default.)
expect_ok "set routing table main route 192.88.99.0/24 next-hop 10.0.1.10; commit" set_commit "$SOCK" set routing table main route 192.88.99.0/24 next-hop 10.0.1.10
sleep 1
k_default && twin_default $DHCP_GW && [ "$(k_defaults)" = 2 ] && pass "after a commit the kernel still has both, and no third" || fail "defaults after the commit: $(k ip -4 route show table all | grep '^default ' | tr '\n' ';')"
# No line: nothing the twin holds for the lease changed, and nothing was put back.
[ "$(lease_lines)" = "$w" ] && pass "and what the twin holds for the lease did not change, and nothing was written again" || fail "what the twin holds for the lease changed or was written again $(( $(lease_lines) - w )) times"
expect_ok "the host's ping to $SRV is answered" srv_ping
k ip route del default via $DHCP_GW dev $TW proto static metric 50
expect_eventually "the operator's default deleted: none is imported any more" 10 rib_no_lcp_default
twin_default $DHCP_GW && [ "$(k_defaults)" = 1 ] && pass "the lease's default is the one left in the kernel" || fail "defaults: $(k ip -4 route show table all | grep '^default ' | tr '\n' ';')"
expect_eventually "and a lookup of $SRV selects it again" 10 lookup_dhcp
own_default_not_imported "after the operator's default came and went"

section "a server that gives another address at the renewal"
n=$(releases)
pkill -F "$RUNDIR/dnsmasq.pid"; sleep 1
a=$DHCP_ADDR
# dnsmasq picks the first lease at random: the reservation is for another address.
NEWA=192.0.2.58; [ "${a%/*}" = $NEWA ] && NEWA=192.0.2.59
DNSMASQ_EXTRA="--dhcp-host=$WMAC,$NEWA"
dnsmasq_start $P eth0 || { finish; exit 1; }
other_address() { local b; b=$(dhcp_field "$SOCK" $W address); [ -n "$b" ] && [ "$b" != "$a" ] && bound; }
expect_eventually "the client has another address at its renewal" 120 other_address
b=$(dhcp_field "$SOCK" $W address)
[ "$b" = $NEWA/24 ] && pass "it is the reserved one, $b" || fail "the reservation was $NEWA, the lease is $b"
expect_eventually "lcp-$W holds $b" 10 twin_addr "$b"
twin_addr "$a" && fail "and still holds $a" || pass "and no longer holds $a"
expect_eventually "the default route is there, through $DHCP_GW" 10 twin_default $DHCP_GW
expect_ok "the host's ping to $SRV is answered from the new address" srv_ping
DHCP_ADDR=$b; DHCP_A=${b%/*}
ip -n $P route replace 10.0.1.0/24 via $DHCP_A

section "no-default-route, by commit"
expect_ok "set interfaces $W dhcp no-default-route; commit" set_commit "$SOCK" set interfaces $W dhcp no-default-route
expect_eventually "no default route on the twin" 10 no_twin_default
twin_addr "$DHCP_ADDR" && pass "the address stays" || fail "the address went with it"
expect_ok "delete interfaces $W dhcp no-default-route; commit" set_commit "$SOCK" delete interfaces $W dhcp no-default-route
expect_eventually "the default route is back" 10 twin_default $DHCP_GW

section "an address deleted from the twin by hand: back at the next commit"
k ip addr del "$DHCP_ADDR" dev $TW
twin_noaddr && pass "the address is gone" || fail "the address is still there"
expect_ok "set routing table main route 203.0.113.0/24 next-hop 10.0.1.10; commit" set_commit "$SOCK" set routing table main route 203.0.113.0/24 next-hop 10.0.1.10
expect_eventually "the twin holds $DHCP_ADDR again" 10 twin_addr "$DHCP_ADDR"
# What the kernel dropped with the address, the default route, comes back with it.
expect_eventually "and the default route with it" 10 twin_default $DHCP_GW

section "the twin's link down and up: the kernel dropped the default route, it comes back"
k ip link set $TW down
no_twin_default && pass "the kernel dropped the default route with the link" || fail "the default route survived the link down"
k ip link set $TW up
expect_eventually "the default route is back, with no commit" 15 twin_default $DHCP_GW
# The re-read of the kernel a link change asks for finds the route put back.
sleep 2
own_default_not_imported "after the twin's link went down and up"

section "the port's link goes down and comes back (the cable): link-follow and the twin"
# link-follow (routing stops using a port whose link is down) and the twin's
# own carrier follow the same link. The lease is not given up, the kernel keeps
# a twin that lost its carrier with its address and routes, and the writer has
# nothing to put back: the RIB's side is the connected network and the default
# route going out and coming back, the kernel's side is left alone.
rib_net() { rc "$SOCK" show rib | grep -qE "^192\.0\.2\.0/24 "; }
rib_no_net() { local o; o=$(rc "$SOCK" show rib 2>/dev/null) && [ -n "$o" ] && ! grep -qE "^192\.0\.2\.0/24 " <<<"$o"; }
carrier() { [ "$(k cat /sys/class/net/$TW/carrier 2>/dev/null)" = "$1" ]; }
lease_lines_now
ip -n $P link set eth0 down
expect_eventually "the twin has no carrier" 10 carrier 0
expect_eventually "link-follow takes the leased network out of the RIB" 10 rib_no_net
bound && pass "the lease is kept" || fail "the lease went with the link"
twin_addr "$DHCP_ADDR" && twin_default $DHCP_GW && pass "the twin keeps its address and its default route" || fail "the twin lost them: $(k ip -4 addr show dev $TW | tr '\n' ';') $(k ip -4 route show table all | grep '^default ' | tr '\n' ';')"
ip -n $P link set eth0 up
expect_eventually "the twin has its carrier back" 10 carrier 1
expect_eventually "the leased network is back in the RIB after the up hold" 15 rib_net
expect_eventually "and so is 0.0.0.0/0 from dhcp" 15 rib_default_dhcp
twin_addr "$DHCP_ADDR" && twin_default $DHCP_GW && pass "the twin still has its address and its default route" || fail "the twin lost them in the flap"
# As above: no change of what the twin holds, and nothing written again.
[ "$(lease_lines)" = "$w" ] && pass "and what it holds for the lease did not change in the flap, and nothing was written again" || fail "what the twin holds for the lease changed or was written again $(( $(lease_lines) - w )) times"
expect_ok "the host's ping to $SRV is answered after the flap" srv_ping

section "a commit that restarts the ports and rebuilds the twin: the lease is kept"
a=$DHCP_ADDR; i=$(twin_index); n=$(releases); d=$(discovers)
expect_ok "set interfaces ${T}l linux-cp on; commit" set_commit "$SOCK" set interfaces ${T}l linux-cp on
expect_eventually "the lease is on the twin again" 30 lease_here
[ "$(twin_index)" != "$i" ] && pass "it is a new twin: ifindex $i, now $(twin_index)" || fail "the twin is the old one"
[ "$(dhcp_field "$SOCK" $W address)" = "$a" ] && pass "the address is the one it had: $a" || fail "the address was $a, now $(dhcp_field "$SOCK" $W address)"
sleep 2
[ "$(releases)" = "$n" ] && pass "no DHCPRELEASE" || fail "dnsmasq logged $(( $(releases) - n )) DHCPRELEASE"
[ "$(discovers)" = "$d" ] && pass "no DHCPDISCOVER" || fail "dnsmasq logged $(( $(discovers) - d )) DHCPDISCOVER"
expect_ok "the host's ping to $SRV is answered" srv_ping
own_default_not_imported "on the rebuilt twin"

section "a port restart that fails, with dhcp deleted in it: the old configuration comes back, with its lease on the twin"
rc "$SOCK" delete interfaces $W dhcp >/dev/null
rc "$SOCK" set interfaces ${T}nope driver afpacket >/dev/null
OUT=$(rc "$SOCK" commit 2>&1)
grep -q "previous config restored" <<<"$OUT" && pass "the commit failed and the previous config was restored" || fail "commit: $OUT"
rc "$SOCK" discard >/dev/null 2>&1
expect_eventually "the lease is on the twin" 30 lease_here
[ "$(dhcp_field "$SOCK" $W address)" = "$a" ] && pass "the address is the one it had" || fail "the address was $a, now $(dhcp_field "$SOCK" $W address)"
expect_ok "the host's ping to $SRV is answered" srv_ping

section "deactivate and activate the interface"
expect_ok "deactivate interfaces $W; commit" set_commit "$SOCK" deactivate interfaces $W
expect_eventually "the twin is gone, or holds no leased address" 20 twin_gone_or_noaddr
expect_ok "activate interfaces $W; commit" set_commit "$SOCK" activate interfaces $W
expect_eventually "a lease is on the twin again" 40 lease_here

section "a commit-confirmed that deletes dhcp and runs out"
rc "$SOCK" delete interfaces $W dhcp >/dev/null
expect_ok "commit -confirm 20s" rc "$SOCK" commit -confirm 20s
expect_eventually "the address leaves the twin" 15 twin_noaddr
expect_eventually "the rollback puts a lease on the twin again" 60 lease_here

section "dhcp deleted, by commit: the address is released"
n=$(releases)
a=$(dhcp_field "$SOCK" $W address); a=${a%/*}
# An operator's route through the leased network: the kernel drops it with the
# address, without a word, and the RIB must follow.
k ip route add 198.19.0.0/24 via $DHCP_GW dev $TW proto static
rib_198() { rc "$SOCK" show rib | grep -q "^198\.19\.0\.0/24 "; }
rib_no198() { local o; o=$(rc "$SOCK" show rib 2>/dev/null) && [ -n "$o" ] && ! grep -q "^198\.19\.0\.0/24 " <<<"$o"; }
expect_eventually "the route through the twin is in the RIB" 10 rib_198
expect_ok "delete interfaces $W dhcp; commit" set_commit "$SOCK" delete interfaces $W dhcp
expect_eventually "dnsmasq logged a DHCPRELEASE of $a" 10 grep -q "DHCPRELEASE(.*) $a " "$DNSMASQ_LOG"
expect_eventually "the address is off the twin" 10 twin_noaddr
no_twin_default && pass "and so is the default route" || fail "the twin still has a default route: $(k ip -4 route show table all | grep "^default ")"
expect_noping "the leased address no longer answers" $P "$a"
expect_eventually "the route the kernel dropped with the address is out of the RIB" 10 rib_no198

section "linux-cp deleted and set again, with a lease"
expect_ok "set interfaces $W dhcp; commit" set_commit "$SOCK" set interfaces $W dhcp
expect_eventually "the lease is on the twin" 40 lease_here
a=$(dhcp_field "$SOCK" $W address)
expect_ok "delete interfaces $W linux-cp; commit" set_commit "$SOCK" delete interfaces $W linux-cp
expect_eventually "the twin is gone" 10 bash -c "! ip -n $R link show $TW"
[ "$(dhcp_field "$SOCK" $W address)" = "$a" ] && bound && pass "the lease is still $a, bound" || fail "after the twin went: [$(dhcp_field "$SOCK" $W state)] [$(dhcp_field "$SOCK" $W address)]"
rib_default_dhcp && pass "and the default route is still in the RIB" || fail "no 0.0.0.0/0 from dhcp in the RIB"
expect_ok "set interfaces $W linux-cp on; commit" set_commit "$SOCK" set interfaces $W linux-cp on
expect_eventually "the lease is on the new twin" 30 lease_here
[ "$(dhcp_field "$SOCK" $W address)" = "$a" ] && pass "it is the same lease" || fail "the address was $a, now $(dhcp_field "$SOCK" $W address)"

section "a lease that runs out"
pkill -F "$RUNDIR/dnsmasq.pid"
expect_eventually "the address leaves the twin when the lease ends" 150 twin_noaddr
no_twin_default && pass "and so does the default route" || fail "the twin still has a default route: $(k ip -4 route show table all | grep "^default ")"
DNSMASQ_EXTRA=""
dnsmasq_start $P eth0 || { finish; exit 1; }
expect_eventually "a new lease is on the twin" 60 lease_here

section "a VLAN with dhcp and linux-cp: its twin has the lease"
# On a port of its own that sorts after $W, so that $W keeps the default route
# (one per table, from the first interface) and the VLAN gets the address and
# its network. The server is a second dnsmasq on a VLAN device of the peer.
rlink ${T}z $P eth1
ip -n $P link add link eth1 name eth1.100 type vlan id 100
ip -n $P link set eth1.100 up
ip -n $P addr add 198.18.0.1/24 dev eth1.100
ip netns exec $P /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
	--interface=eth1.100 --bind-interfaces --dhcp-authoritative \
	--dhcp-range=198.18.0.50,198.18.0.60,255.255.255.0,2m --dhcp-option=option:router,198.18.0.1 \
	--dhcp-leasefile="$RUNDIR/dnsmasq2.leases" --pid-file="$RUNDIR/dnsmasq2.pid" \
	--log-dhcp --log-facility="$RUNDIR/dnsmasq2.log" >"$RUNDIR/dnsmasq2.out" 2>&1 &
_PIDS+=("$!")
for l in "set interfaces ${T}z driver afpacket" "set interfaces ${T}z linux-cp on" "set interfaces ${T}z vlan 100 linux-cp on" "set interfaces ${T}z vlan 100 dhcp"; do
	rc "$SOCK" $l >/dev/null
done
expect_ok "commit" rc "$SOCK" commit
VT=lcp-${T}z.100
vlan_bound() { dhcp_is "$SOCK" ${T}z.100 bound; }
expect_eventually "${T}z.100 is bound" 40 vlan_bound
VADDR=$(dhcp_field "$SOCK" ${T}z.100 address)
case "$VADDR" in 198.18.0.5[0-9]/24 | 198.18.0.60/24) pass "its address, $VADDR, is in the second server's range" ;; *) fail "its address is [$VADDR]" ;; esac
vtwin_addr() { k ip -4 -o addr show dev $VT 2>/dev/null | grep -q "inet $VADDR "; }
expect_eventually "the VLAN's twin, $VT, holds $VADDR" 10 vtwin_addr
k ip -4 route show dev $VT | grep -q "^198\.18\.0\.0/24 .*proto kernel" && pass "and has the leased network as proto kernel" || fail "no connected route on $VT: $(k ip -4 route show dev $VT | tr '\n' ';')"
[ "$(k ip -4 route show table all | grep -c "^default ")" = 1 ] && twin_default $DHCP_GW && pass "the one default route is still through $DHCP_GW on $TW" || fail "default routes: $(k ip -4 route show default | tr '\n' ';')"
expect_ok "the host's kernel pings the VLAN's server from the leased address" k ping -c2 -W2 -I "${VADDR%/*}" 198.18.0.1
expect_ok "and the first lease is still on its twin" lease_here

section "the daemon killed"
kill -KILL "$LASTPID" 2>/dev/null
expect_eventually "the twin, with its address and route, is gone" 10 bash -c "! ip -n $R link show $TW"
finish
