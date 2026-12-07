#!/usr/bin/env bash
# 486 - Route changes the kernel makes without saying so, and a netlink feed
# that overflows.
#
# linux-cp imports the routes a routing daemon installs on a twin by following
# netlink notifications. Linux leaves several changes out of those, and each
# one left the dataplane forwarding on a route the kernel no longer had. These
# are the bugs VPP's linux-cp plugin went through after it shipped; replaying
# them here found the same ones:
#
#   - a twin set down (`ip link set lcp-X down`, FRR's `shutdown`): its IPv4
#     routes vanish with no RTM_DELROUTE, the VLAN twins' with them, and a
#     multipath route keeps the hop, flagged dead
#   - `ip nexthop del`: the IPv4 routes on that nexthop object vanish, and a
#     group it was in shrinks, with only an RTM_DELNEXTHOP to show for it
#   - a gateway route replaced by an unreachable or on-link route (BIRD
#     installs `unreachable` when a next hop stops resolving): no deletion of
#     the route that was replaced. The unreachable route is imported as a
#     discard (lab 489); the on-link one is not imported
#   - an IPv6 multipath route losing one hop: the notification is the deletion
#     of that one hop, and it withdrew the whole prefix
#   - the neighbour socket overflowing: it was never subscribed again, so a
#     next hop that resolved afterwards was never imported
#
#   peer  eth0      10.0.0.2 .3, 2001:db8:0:a::2 ::3 ::4 --e486a     [linux-cp]-- Teraplane --e486b [linux-cp]-- host 10.0.1.2
#         eth0.100  10.0.2.2                              --e486a.100 [linux-cp]--
#
# Every stale route is shown the way an operator meets it: the host sends
# packets, and the peer counts what still arrives after the kernel's route is
# gone. Route prefixes are from the documentation ranges, because the twins
# (and so these routes) live in the root namespace.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-420}
source "$(dirname "$0")/../lib/common.sh"
T=e486
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"; TAPV="lcp-${T}a.100"; TAPB="lcp-${T}b"
GA=10.0.0.2; GA2=10.0.0.3; GV=10.0.2.2; GB=10.0.1.2
G6=2001:db8:0:a::2; G6b=2001:db8:0:a::3; G6c=2001:db8:0:a::4
# Nexthop object ids are host-wide and a routing daemon on the host allocates
# its own, so these sit far above anything it counts up to, and the clean-up
# deletes one only when it is plainly this lab's.
NH1=4186000001; NH2=4186000002; NH3=4186000003; NH4=4186000004; NHG=4186000010
nh_mine() { ip nexthop show id "$1" 2>/dev/null | grep -qE "dev lcp-${T}|group $NH3"; }

# Routes that are not on a twin outlive the daemon; take them out on any exit,
# and before the run in case an earlier one was killed.
lab_clean() {
	local p
	for p in 198.51.100.32/28 198.51.100.48/28; do ip route del unreachable $p 2>/dev/null; ip route del $p 2>/dev/null; done
	ip -6 route del unreachable 2001:db8:a2::/48 2>/dev/null
	for p in $NHG $NH1 $NH2 $NH3 $NH4; do nh_mine $p && ip nexthop del id $p 2>/dev/null; done
	return 0
}
lab_clean
trap 'lab_clean; _cleanup; exit 143' INT TERM
trap 'lab_clean; _cleanup' EXIT

strip() { sed 's/\x1b\[[0-9;]*m//g'; }
fib() { rc "$SOCK" show routes 2>/dev/null | strip; }
fib_line() { fib | awk -v p="$1" '$1==p'; }
fib_has() { [ -n "$(fib_line "$1")" ]; }
fib_lacks() { ! fib_has "$1"; }
fib_via() { fib_line "$1" | grep -qF "$2"; }
fib_not_via() { fib_has "$1" && ! fib_via "$1" "$2"; }
rib_cands() { rc "$SOCK" show rib 2>/dev/null | strip | awk -v p="$1" '$1==p' | grep -c lcp; }
neigh_has() { rc "$SOCK" show neighbors 2>/dev/null | strip | grep -qw "$1"; }
kernel_has() { [ -n "$(ip ${2:-} route show "$1" 2>/dev/null)" ]; }
# arrivals <dst> [-6] [peer-iface] : how many of three packets the host sends
# to dst reach the peer.
arrivals() {
	local dst=$1 fam=${2:-} dev=${3:-eth0} f="$RUNDIR/arr.pcap" proto=icmp
	[ "$fam" = -6 ] && proto=icmp6
	rm -f "$f"
	capture $T-p "$dev" "$proto and dst host $dst" "$f"
	innns $T-h ping $fam -c3 -i0.2 -W1 "$dst" >/dev/null 2>&1
	sleep 0.3; stop_capture
	tcpdump -nr "$f" 2>/dev/null | wc -l
}
reaches() { local d=$1 n; shift; n=$(arrivals "$@"); [ "$n" -ge 2 ] && pass "$d ($n of 3 packets reached the peer)" || fail "$d ($n of 3 packets reached the peer)"; }
dropped() { local d=$1 n; shift; n=$(arrivals "$@"); [ "$n" -eq 0 ] && pass "$d (0 of 3 packets reached the peer)" || fail "$d ($n of 3 packets still reached the peer)"; }

section "Topology: a peer on a linux-cp trunk with a VLAN, a host on a second linux-cp interface"
nsadd $T-p; vlink ${T}a $T-p eth0
innns $T-p ip addr add $GA/24 dev eth0
innns $T-p ip addr add $GA2/24 dev eth0
for a in $G6 $G6b $G6c; do innns $T-p ip -6 addr add $a/64 dev eth0 nodad; done
innns $T-p ip link add link eth0 name eth0.100 type vlan id 100
innns $T-p ip link set eth0.100 up
innns $T-p ip addr add $GV/24 dev eth0.100
innns $T-p ip route add 10.0.1.0/24 via 10.0.0.1
innns $T-p ip -6 route add 2001:db8:0:b::/64 via 2001:db8:0:a::1
nsadd $T-h; vlink ${T}b $T-h eth0
innns $T-h ip addr add $GB/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
innns $T-h ip -6 addr add 2001:db8:0:b::2/64 dev eth0 nodad; innns $T-h ip -6 route add default via 2001:db8:0:b::1
# The wire ends are kernel interfaces too, and a packet socket does not take a
# frame away from the kernel: on a host that forwards, Linux would route a
# second copy of every packet over the routes on the twins, and the peer would
# count packets the dataplane never sent. Keep the kernel off them.
for i in ${T}a ${T}b; do
	ip link set $i arp off 2>/dev/null
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv6.conf.$i.disable_ipv6=1
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8:0:a::1/64;
        linux-cp on;
        vlan 100 { address 10.0.2.1/24; linux-cp on; }
    }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:0:b::1/64; linux-cp on; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
DPID=$LASTPID
wait_for 6 ip link show "$TAPV"
ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPV" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 \
  && pass "the three twins exist ($TAPA, $TAPV, $TAPB)" || { fail "twins missing"; ip -br link | grep lcp- | sed 's/^/  /'; finish; exit 1; }
wait_for 5 ip -6 route show 2001:db8:0:a::/64 dev $TAPA

section "A route a daemon would install is imported and carries traffic"
ip route add 198.51.100.0/28 via $GA dev $TAPA proto static
ip route add 198.51.100.16/28 via $GV dev $TAPV proto static
ip -6 route add 2001:db8:a1::/48 via $G6 dev $TAPA proto static
expect_eventually "the IPv4 route on the trunk twin is imported" 5 fib_via 198.51.100.0/28 $GA
expect_eventually "the IPv4 route on the VLAN twin is imported" 5 fib_via 198.51.100.16/28 $GV
expect_eventually "the IPv6 route is imported" 5 fib_via 2001:db8:a1::/48 $G6
reaches "IPv4 through the trunk twin's route" 198.51.100.9
reaches "IPv4 through the VLAN twin's route" 198.51.100.25 "" eth0.100
reaches "IPv6 through the trunk twin's route" 2001:db8:a1::9 -6

section "A gateway route replaced by an unreachable route (what BIRD does when a next hop stops resolving)"
ip route add 198.51.100.32/28 via $GA dev $TAPA proto static
ip -6 route add 2001:db8:a2::/48 via $G6 dev $TAPA proto static
wait_for 5 fib_has 198.51.100.32/28; wait_for 5 fib_has 2001:db8:a2::/48
reaches "before the replace, IPv4" 198.51.100.41
ip route replace unreachable 198.51.100.32/28 proto static
ip -6 route replace unreachable 2001:db8:a2::/48 proto static
expect_eventually "IPv4: a discard route takes the gateway route's place" 5 fib_via 198.51.100.32/28 discard
expect_eventually "IPv6: a discard route takes the gateway route's place" 5 fib_via 2001:db8:a2::/48 discard
dropped "IPv4: nothing is forwarded to the old gateway" 198.51.100.41
dropped "IPv6: nothing is forwarded to the old gateway" 2001:db8:a2::9 -6
ip route replace 198.51.100.32/28 via $GA2 dev $TAPA proto static
ip -6 route replace 2001:db8:a2::/48 via $G6b dev $TAPA proto static
expect_eventually "IPv4: replaced back by a gateway route, it is imported again" 5 fib_via 198.51.100.32/28 $GA2
expect_eventually "IPv6: replaced back by a gateway route, it is imported again" 5 fib_via 2001:db8:a2::/48 $G6b
reaches "IPv4 forwards again" 198.51.100.41
ip route del 198.51.100.32/28; ip -6 route del 2001:db8:a2::/48

section "A gateway route replaced by an on-link route"
ip route add 198.51.100.48/28 via $GA dev $TAPA proto static
wait_for 5 fib_has 198.51.100.48/28
ip route replace 198.51.100.48/28 dev $TAPA proto static
expect_eventually "the old gateway route is withdrawn (on-link routes are not imported)" 5 fib_lacks 198.51.100.48/28
ip route del 198.51.100.48/28

section "A daemon's route replaced by hand, then deleted"
ip route add 198.51.100.64/28 via $GA dev $TAPA proto bgp
wait_for 5 fib_via 198.51.100.64/28 $GA
ip route replace 198.51.100.64/28 via $GA2 dev $TAPA proto static
expect_eventually "the hand-made route wins" 5 fib_via 198.51.100.64/28 $GA2
n=$(rib_cands 198.51.100.64/28)
[ "$n" -eq 1 ] && pass "the RIB holds one candidate for the prefix, as the kernel holds one route" \
  || { fail "the RIB holds $n linux-cp candidates for a prefix the kernel has one route for"; rc "$SOCK" show rib | strip | grep -F 198.51.100.64 | sed 's/^/    /'; }
ip route del 198.51.100.64/28
expect_eventually "deleted in the kernel, it is gone here (the daemon's route does not come back)" 5 fib_lacks 198.51.100.64/28
dropped "nothing is forwarded on the replaced route" 198.51.100.73

section "An IPv6 multipath route loses its hops one at a time"
ip -6 route add 2001:db8:a3::/48 proto static nexthop via $G6 dev $TAPA nexthop via $G6b dev $TAPA nexthop via $G6c dev $TAPA
hops3() { fib_via 2001:db8:a3::/48 $G6 && fib_via 2001:db8:a3::/48 $G6b && fib_via 2001:db8:a3::/48 $G6c; }
expect_eventually "all three hops are imported" 5 hops3
ip -6 route del 2001:db8:a3::/48 via $G6b dev $TAPA
hops2() { fib_via 2001:db8:a3::/48 $G6 && fib_via 2001:db8:a3::/48 $G6c && ! fib_via 2001:db8:a3::/48 $G6b; }
expect_eventually "one hop deleted: the other two remain" 5 hops2
reaches "the prefix still forwards" 2001:db8:a3::9 -6
ip -6 route del 2001:db8:a3::/48 via $G6 dev $TAPA
hops1() { fib_via 2001:db8:a3::/48 $G6c && ! fib_via 2001:db8:a3::/48 "$G6 " && ! fib_via 2001:db8:a3::/48 $G6b; }
expect_eventually "a second hop deleted: the last one remains" 5 hops1
reaches "the prefix still forwards over the last hop" 2001:db8:a3::9 -6
ip -6 route del 2001:db8:a3::/48 via $G6c dev $TAPA
expect_eventually "the last hop deleted: the prefix is withdrawn" 5 fib_lacks 2001:db8:a3::/48
dropped "nothing is forwarded once every hop is gone" 2001:db8:a3::9 -6

section "A nexthop object is deleted under its routes"
if ip nexthop show id $NH1 >/dev/null 2>&1 || ip nexthop show id $NHG >/dev/null 2>&1; then
	info "nexthop id $NH1 or $NHG is in use on this host by something else; skipping"
elif ip nexthop add id $NH1 via $GA dev $TAPA 2>/dev/null; then
	ip route add 198.51.100.80/28 nhid $NH1 proto static
	ip nexthop add id $NH2 via $G6 dev $TAPA
	ip -6 route add 2001:db8:a4::/48 nhid $NH2 proto static
	expect_eventually "IPv4 route on a nexthop object is imported" 5 fib_via 198.51.100.80/28 $GA
	expect_eventually "IPv6 route on a nexthop object is imported" 5 fib_via 2001:db8:a4::/48 $G6
	reaches "before the delete" 198.51.100.89
	ip nexthop del id $NH1; ip nexthop del id $NH2
	kernel_has 198.51.100.80/28 && fail "setup: the kernel kept the route after its nexthop was deleted"
	expect_eventually "IPv4: the route is withdrawn with its nexthop" 5 fib_lacks 198.51.100.80/28
	expect_eventually "IPv6: the route is withdrawn with its nexthop" 5 fib_lacks 2001:db8:a4::/48
	dropped "nothing is forwarded on the deleted nexthop's route" 198.51.100.89
	# A group loses a member: the route stays, with one hop fewer, and the
	# kernel sends no route notification at all.
	ip nexthop add id $NH3 via $GA dev $TAPA; ip nexthop add id $NH4 via $GV dev $TAPV
	ip nexthop add id $NHG group $NH3/$NH4
	ip route add 198.51.100.96/28 nhid $NHG proto static
	grp2() { fib_via 198.51.100.96/28 $GA && fib_via 198.51.100.96/28 $GV; }
	expect_eventually "a route on a nexthop group is imported with both hops" 5 grp2
	ip nexthop del id $NH4
	if ip route show 198.51.100.96/28 | grep -qF "$GV"; then
		info "the kernel still lists the deleted member's hop (another routing daemon on this host re-created it); not asserting the group case"
	else
		expect_eventually "a group member deleted: its hop leaves the imported route" 5 fib_not_via 198.51.100.96/28 $GV
	fi
	ip route del 198.51.100.96/28 2>/dev/null; ip nexthop del id $NHG 2>/dev/null; ip nexthop del id $NH3 2>/dev/null
else
	info "this kernel or iproute2 has no nexthop objects; skipping"
fi

section "A twin is set down: the kernel flushes its IPv4 routes without a word"
ip route add 198.51.100.112/28 proto static nexthop via $GA dev $TAPA nexthop via $GB dev $TAPB
ecmp2() { fib_via 198.51.100.112/28 $GA && fib_via 198.51.100.112/28 $GB; }
expect_eventually "a multipath route over two twins is imported with both hops" 5 ecmp2
ip link set $TAPA down
kernel_has 198.51.100.0/28 && fail "setup: the kernel kept the trunk twin's IPv4 route across link down"
kernel_has 198.51.100.16/28 && fail "setup: the kernel kept the VLAN twin's IPv4 route across link down"
expect_eventually "the trunk twin's IPv4 route is withdrawn" 5 fib_lacks 198.51.100.0/28
expect_eventually "the VLAN twin's IPv4 route is withdrawn (it went down with its trunk)" 5 fib_lacks 198.51.100.16/28
expect_eventually "the IPv6 route is withdrawn" 5 fib_lacks 2001:db8:a1::/48
expect_eventually "the multipath route keeps only the hop on the twin that is up" 5 fib_not_via 198.51.100.112/28 $GA
dropped "nothing is forwarded on the flushed route" 198.51.100.9
dropped "nothing is forwarded on the VLAN twin's flushed route" 198.51.100.25 "" eth0.100
ip -6 addr show dev $TAPA | grep -q 2001:db8:0:a::1 && pass "the twin kept its IPv6 address while down" \
  || fail "the twin lost its IPv6 address when it was set down"
ip link set $TAPA up
expect_eventually "twin up again: the multipath route has both hops back" 8 ecmp2
ip -6 addr show dev $TAPA | grep -q 2001:db8:0:a::1 && pass "the twin still has its IPv6 address after coming back up" \
  || fail "the twin has no IPv6 address after coming back up"
fib_lacks 198.51.100.0/28 && pass "the flushed route stays out until something installs it again" \
  || fail "the flushed route came back by itself; the kernel has: $(ip route show 198.51.100.0/28)"
wait_for 5 ip -6 route show 2001:db8:0:a::/64 dev $TAPA
ip route add 198.51.100.0/28 via $GA dev $TAPA proto static
ip route add 198.51.100.16/28 via $GV dev $TAPV proto static
ip -6 route add 2001:db8:a1::/48 via $G6 dev $TAPA proto static
expect_eventually "installed again, the IPv4 route is imported" 5 fib_via 198.51.100.0/28 $GA
expect_eventually "installed again, the IPv6 route is imported" 5 fib_via 2001:db8:a1::/48 $G6
reaches "IPv4 forwards again through the trunk twin's route" 198.51.100.9
reaches "IPv4 forwards again through the VLAN twin's route" 198.51.100.25 "" eth0.100
reaches "IPv6 forwards again" 2001:db8:a1::9 -6
ip route del 198.51.100.112/28

section "The netlink sockets overflow while the daemon is stalled"
B="$RUNDIR/batch"
awk -v d=$TAPA -v g=$GA 'BEGIN{for(a=0;a<240;a++)for(b=0;b<250;b++)printf "route add 198.18.%d.%d/32 via %s dev %s proto static\n",a,b,g,d}' >"$B.add"
awk 'BEGIN{for(a=40;a<240;a++)for(b=0;b<250;b++)printf "route del 198.18.%d.%d/32\n",a,b}' >"$B.del"
awk -v d=$TAPV 'BEGIN{for(a=0;a<200;a++)for(b=3;b<=250;b++)printf "neigh replace 10.0.2.%d lladdr 02:00:00:00:%02x:%02x dev %s nud permanent\n",b,a,b,d}' >"$B.nadd"
awk -v d=$TAPV 'BEGIN{for(b=3;b<=250;b++)printf "neigh del 10.0.2.%d dev %s\n",b,d}' >"$B.ndel"
# Five neighbours the daemon knows before the stall and the kernel deletes
# during it: their deletions are lost with the socket, so only a re-read of the
# kernel's table can withdraw them.
for b in 201 202 203 204 205; do ip neigh replace 10.0.2.$b lladdr 02:00:00:00:02:0$((b-200)) dev $TAPV nud permanent; done
known5() { [ "$(rc "$SOCK" show neighbors 2>/dev/null | strip | grep -c '10\.0\.2\.20[1-5] ')" -eq 5 ]; }
expect_eventually "setup: five neighbours are imported before the stall" 5 known5
kill -STOP $DPID
ip -batch "$B.add"; ip -batch "$B.del"; ip -batch "$B.nadd"; ip -batch "$B.ndel"
kill -CONT $DPID
kroutes=$(ip route show proto static dev $TAPA | grep -c '^198\.18\.')
[ "$kroutes" -eq 10000 ] && pass "setup: the kernel ends with 10000 of the 60000 routes" || fail "setup: the kernel has $kroutes routes in 198.18.0.0/15, want 10000"
synced() { [ "$(fib | grep -c '^198\.18\.')" -eq "$kroutes" ]; }
expect_eventually "routes: the import matches the kernel again" 60 synced
wait_for 20 grep -q 'neighbor subscription overflowed' "$LASTLOG"
if grep -q 'neighbor subscription overflowed' "$LASTLOG"; then
	pass "the neighbour socket overflowed and was subscribed again"
	nstale() { [ "$(rc "$SOCK" show neighbors 2>/dev/null | strip | grep -c '10\.0\.2\.20[1-5] ')" -eq 0 ]; }
	expect_eventually "the five neighbours the kernel deleted during the stall are withdrawn" 10 nstale
else
	fail "the storm did not overflow the neighbour socket, so this run proves nothing about renewing it"
fi
ip neigh replace 10.0.0.88 lladdr 02:00:00:00:00:88 dev $TAPA nud permanent
expect_eventually "a neighbour learned after the overflow is imported" 10 neigh_has 10.0.0.88
ip route add 198.51.100.128/28 via $GA dev $TAPA proto static
expect_eventually "a route installed after the overflow is imported" 10 fib_via 198.51.100.128/28 $GA
reaches "and it forwards" 198.51.100.137
ip route flush proto static dev $TAPA 2>/dev/null
gone() { [ "$(fib | grep -c '^198\.18\.')" -eq 0 ]; }
expect_eventually "the 10000 routes are withdrawn when the kernel flushes them" 60 gone

section "The daemon is still healthy"
kill -0 $DPID 2>/dev/null && pass "teraplane is running" || fail "teraplane exited"
grep -qiE 'panic|fatal error|DATA RACE' "$LASTLOG" && { fail "the daemon log holds a panic or a race"; grep -iE 'panic|fatal error|DATA RACE' "$LASTLOG" | head -5 | sed 's/^/    /'; } \
  || pass "no panic in the daemon log"
grep -E 're-read the kernel|overflowed' "$LASTLOG" | strip | cut -c1-220 | tail -8 | sed 's/^/    log: /'
finish
