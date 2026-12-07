#!/usr/bin/env bash
# 489 - Kernel discard routes (blackhole, unreachable, prohibit) reach the
# dataplane.
#
# A routing daemon keeps traffic off the wire with a route that has no next
# hop: the `Null0` route behind a BGP aggregate, a remotely triggered black
# hole for one address under attack, the `unreachable` route BIRD installs
# when a next hop stops resolving. linux-cp found an import by the twin a route
# leaves through, and these name none, so none was imported: the kernel dropped
# the packets and the dataplane forwarded them along the covering route.
#
# They are imported as discard routes now. With no twin to go by, the kernel
# table says which Teraplane table a route belongs in:
#
#   - the main kernel table: the table of the twins that are in no kernel VRF,
#     provided they all share one. When they do not, nothing is imported from
#     it and the log says to give each table a kernel VRF
#   - a kernel VRF's table: the table of the twins enslaved to that VRF
#   - a discard default route is never imported (`unreachable default metric
#     4278198272` is the convention in every kernel VRF, and it would beat a
#     default the dataplane learned natively)
#   - `throw` stays unimported
#
#   peer  10.0.0.2 .3, 2001:db8:0:a::2 --e489a [linux-cp, main]-- Teraplane --e489b [linux-cp, main]-- host 10.0.1.2
#   third 10.0.9.2                     --e489c [linux-cp, blue]--
#
# Every case is shown the way an operator meets it: the host sends packets
# into a discarded prefix, and the peer counts what arrives. Route prefixes are
# from the documentation ranges, because the twins (and so these routes) live
# in the root namespace. Hand-made "daemon" routes carry `proto bird`: FRR's
# zebra, started at the end, removes kernel routes that carry its own protocols.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-360}
source "$(dirname "$0")/../lib/common.sh"
T=e489
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"; TAPB="lcp-${T}b"; TAPC="lcp-${T}c"
VRF="vrf-$T"; KT=1489
GA=10.0.0.2; GA2=10.0.0.3; G6=2001:db8:0:a::2; GC=10.0.9.2
# Nexthop object ids are host-wide and a routing daemon on the host allocates
# its own: this one sits far above anything it counts up to.
NHB=4186000090
FRR=/run/frr-${T}r
MAIN4="198.51.100.0/24 198.51.100.77/32 198.51.100.80/32 198.51.100.96/28 198.51.100.128/26 198.51.100.192/26 198.51.100.250/32 203.0.112.0/23 203.0.113.0/24 192.0.2.0/24 192.0.2.64/26 192.0.2.128/26"
MAIN6="2001:db8:b0::/44 2001:db8:b1::77/128 2001:db8:b2::/48 2001:db8:b9::/48"

frr_stop() { local f; for f in "$FRR"/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done; }
lab_clean() {
	local p k
	frr_stop; rm -rf "${FRR:?}"
	for p in $MAIN4; do for k in blackhole unreachable prohibit throw unicast; do
		while ip route del $k $p 2>/dev/null; do :; done
	done; done
	for p in $MAIN6; do for k in blackhole unreachable prohibit unicast; do
		while ip -6 route del $k $p 2>/dev/null; do :; done
	done; done
	ip nexthop show id $NHB 2>/dev/null | grep -q blackhole && ip nexthop del id $NHB 2>/dev/null
	# The VRF's table is this lab's alone.
	ip route flush table $KT 2>/dev/null; ip -6 route flush table $KT 2>/dev/null
	ip -d link show "$VRF" 2>/dev/null | grep -q "vrf table $KT" && ip link del "$VRF" 2>/dev/null
	# The kernel adds an l3mdev rule with the first VRF and never removes it.
	if [ "${HAD_L3MDEV:-1}" = 0 ]; then
		ip rule show | grep -q '^1000:.*l3mdev' && ip rule del pref 1000 2>/dev/null
		ip -6 rule show | grep -q '^1000:.*l3mdev' && ip -6 rule del pref 1000 2>/dev/null
	fi
	return 0
}
HAD_L3MDEV=$( { ip rule show; ip -6 rule show; } | grep -c l3mdev)
lab_clean
trap 'lab_clean; _cleanup; exit 143' INT TERM
trap 'lab_clean; _cleanup' EXIT

strip() { sed 's/\x1b\[[0-9;]*m//g'; }
fib_line() { rc "$SOCK" show routes -table "${2:-main}" 2>/dev/null | strip | awk -v p="$1" '$1==p'; }
fib_has() { [ -n "$(fib_line "$@")" ]; }
fib_lacks() { ! fib_has "$@"; }
fib_via() { fib_line "$1" "${3:-main}" | grep -qF "$2"; }       # <prefix> <next hop or "discard"> [table]
fib_discard() { fib_via "$1" discard "${2:-main}"; }
# rib_discard <prefix> <source> [table]: the prefix has a discard candidate from that source
rib_discard() { rc "$SOCK" show rib -table "${3:-main}" 2>/dev/null | strip | awk -v p="$1" -v s="$2" '$1==p && $2==s && /discard/ {f=1} END{exit !f}'; }
disc() { rc "$SOCK" show counters 2>/dev/null | awk '$1=="drop" && $2=="discard-route" {v=$3} END{print v+0}'; }
arrivals() {
	local dst=$1 fam=${2:-} f="$RUNDIR/arr.pcap" proto=icmp
	[ "$fam" = -6 ] && proto=icmp6
	rm -f "$f"
	capture $T-p eth0 "$proto and dst host $dst" "$f"
	innns $T-h ping $fam -c3 -i0.2 -W1 "$dst" >/dev/null 2>&1
	sleep 0.3; stop_capture
	tcpdump -nr "$f" 2>/dev/null | wc -l
}
reaches() { local d=$1 n; shift; n=$(arrivals "$@"); [ "$n" -ge 2 ] && pass "$d ($n of 3 packets reached the peer)" || fail "$d ($n of 3 packets reached the peer)"; }
dropped() { local d=$1 n; shift; n=$(arrivals "$@"); [ "$n" -eq 0 ] && pass "$d (0 of 3 packets reached the peer)" || fail "$d ($n of 3 packets still reached the peer)"; }
# settle: netlink route notifications are handled in order, so once a marker
# route added now is in the FIB, every route change made before it has been
# looked at. Makes "is not imported" a statement about a decision, not a delay.
settle() {
	ip route add 198.51.100.250/32 via $GA dev $TAPA proto bird
	wait_for 5 fib_has 198.51.100.250/32 || fail "settle: the marker route was never imported"
	ip route del 198.51.100.250/32
	wait_for 5 fib_lacks 198.51.100.250/32
}

section "Topology: a peer and a host on linux-cp interfaces in table main, a third interface in table blue"
ip link add "$VRF" type vrf table $KT 2>/dev/null || { echo "SKIP: this kernel cannot create a VRF device (CONFIG_NET_VRF)"; exit $E2E_SKIP; }
ip link set "$VRF" up
nsadd $T-p; vlink ${T}a $T-p eth0
innns $T-p ip addr add $GA/24 dev eth0; innns $T-p ip addr add $GA2/24 dev eth0
innns $T-p ip -6 addr add $G6/64 dev eth0 nodad
innns $T-p ip route add 10.0.1.0/24 via 10.0.0.1
innns $T-p ip -6 route add 2001:db8:0:b::/64 via 2001:db8:0:a::1
nsadd $T-h; vlink ${T}b $T-h eth0
innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
innns $T-h ip -6 addr add 2001:db8:0:b::2/64 dev eth0 nodad; innns $T-h ip -6 route add default via 2001:db8:0:b::1
nsadd $T-c; vlink ${T}c $T-c eth0
innns $T-c ip addr add $GC/24 dev eth0
# An afpacket port leaves the host kernel on the wire too: keep it from
# answering or forwarding there, or the peer counts the kernel's packets.
for i in ${T}a ${T}b ${T}c; do
	ip link set $i arp off 2>/dev/null
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv6.conf.$i.disable_ipv6=1
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:0:a::1/64; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:0:b::1/64; linux-cp on; }
    ${T}c { driver afpacket; table blue; address 10.0.9.1/24; linux-cp on; }
}
routing {
    table main { }
    table blue { }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
DPID=$LASTPID
wait_for 6 ip link show "$TAPC"
ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 && ip link show "$TAPC" >/dev/null 2>&1 \
  && pass "the three twins exist ($TAPA, $TAPB, $TAPC)" || { fail "twins missing"; ip -br link | grep lcp- | sed 's/^/  /'; finish; exit 1; }
wait_for 5 ip -6 route show 2001:db8:0:a::/64 dev $TAPA
ip route add 198.51.100.0/24 via $GA dev $TAPA proto bird
ip -6 route add 2001:db8:b0::/44 via $G6 dev $TAPA proto bird
expect_eventually "a covering IPv4 route to the peer is imported" 5 fib_via 198.51.100.0/24 $GA
expect_eventually "a covering IPv6 route to the peer is imported" 5 fib_via 2001:db8:b0::/44 $G6
reaches "IPv4 follows the covering route" 198.51.100.77
reaches "IPv6 follows the covering route" 2001:db8:b1::77 -6

section "Twins of one kernel table in two Teraplane tables: nothing can say which table a discard route is for"
# $TAPC (table blue) is in no kernel VRF yet, so the main kernel table serves
# twins of main and of blue.
ip route add blackhole 198.51.100.77/32 proto bird
settle
fib_lacks 198.51.100.77/32 && fib_lacks 198.51.100.77/32 blue \
  && pass "the blackhole route is imported into neither table" || fail "the blackhole route was imported while its table is ambiguous"
grep -q "kernel discard routes .* are not imported from this kernel table" "$LASTLOG" \
  && pass "the log says so, and names the remedy (a kernel VRF per table)" || fail "no warning about the ambiguous kernel table"
[ "$(grep -c 'are not imported from this kernel table' "$LASTLOG")" -eq 1 ] && pass "it says so once" || fail "the warning repeats: $(grep -c 'are not imported from this kernel table' "$LASTLOG") times"

section "The blue twin joins a kernel VRF: the main kernel table now belongs to table main"
ip link set "$TAPC" master "$VRF"
expect_eventually "the blackhole already in the kernel is imported as a discard route" 10 fib_discard 198.51.100.77/32
rib_discard 198.51.100.77/32 lcp && pass "it is a discard candidate from source lcp (a daemon's route)" || { fail "not a discard from source lcp"; rc "$SOCK" show rib | strip | grep 198.51.100.77 | sed 's/^/  /'; }
d0=$(disc)
dropped "IPv4: the black-holed address is dropped, not sent along the covering route" 198.51.100.77
[ "$(disc)" -gt "$d0" ] && pass "and the drops are counted as discard-route ($d0 -> $(disc))" || fail "discard-route did not move ($d0 -> $(disc))"
reaches "IPv4: the address next to it still follows the covering route" 198.51.100.78
fib_lacks 198.51.100.77/32 blue && pass "table blue does not get the main table's discard route" || fail "the main kernel table's discard route is in table blue"

section "IPv6, and the three kinds"
ip -6 route add blackhole 2001:db8:b1::77/128 proto bird
ip route add unreachable 198.51.100.128/26 proto static
ip route add prohibit 198.51.100.192/26 proto bird
ip -6 route add unreachable 2001:db8:b2::/48 proto bird
expect_eventually "IPv6 blackhole host route is a discard route" 5 fib_discard 2001:db8:b1::77/128
expect_eventually "IPv4 unreachable route is a discard route" 5 fib_discard 198.51.100.128/26
expect_eventually "IPv4 prohibit route is a discard route" 5 fib_discard 198.51.100.192/26
expect_eventually "IPv6 unreachable route is a discard route" 5 fib_discard 2001:db8:b2::/48
rib_discard 198.51.100.128/26 lcp-static && pass "a hand-made one (proto static) lands under source lcp-static" || fail "the proto static discard route is not under lcp-static"
rib_discard 198.51.100.192/26 lcp && pass "a daemon's lands under source lcp" || fail "the daemon's discard route is not under lcp"
dropped "IPv6: the black-holed address is dropped" 2001:db8:b1::77 -6
reaches "IPv6: the address next to it still follows the covering route" 2001:db8:b1::78 -6
dropped "IPv4: the unreachable prefix is dropped" 198.51.100.130
dropped "IPv4: the prohibit prefix is dropped" 198.51.100.200
dropped "IPv6: the unreachable prefix is dropped" 2001:db8:b2::9 -6

section "A throw route is still not imported"
ip route add throw 198.51.100.96/28 proto bird
settle
fib_lacks 198.51.100.96/28 && pass "the throw route is not in the FIB" || fail "the throw route was imported"
reaches "its traffic follows the covering route" 198.51.100.100
ip route del throw 198.51.100.96/28

section "Replaced by a gateway route and back (the kernel announces a replace, never a deletion)"
ip route replace 198.51.100.77/32 via $GA2 dev $TAPA proto bird
expect_eventually "blackhole replaced by a gateway route: forwarded to that gateway" 5 fib_via 198.51.100.77/32 $GA2
reaches "and the packets arrive" 198.51.100.77
ip route replace blackhole 198.51.100.77/32 proto bird
expect_eventually "gateway route replaced by a blackhole: a discard route again" 5 fib_discard 198.51.100.77/32
dropped "and the packets are dropped" 198.51.100.77
ip -6 route replace 2001:db8:b2::/48 via $G6 dev $TAPA proto bird
expect_eventually "IPv6 unreachable replaced by a gateway route: forwarded to that gateway" 5 fib_via 2001:db8:b2::/48 $G6
ip -6 route replace unreachable 2001:db8:b2::/48 proto bird
expect_eventually "IPv6 gateway route replaced by unreachable: a discard route again" 5 fib_discard 2001:db8:b2::/48

section "Deleted: the covering route carries the traffic again"
ip route del blackhole 198.51.100.77/32
ip -6 route del blackhole 2001:db8:b1::77/128
ip route del unreachable 198.51.100.128/26
ip route del prohibit 198.51.100.192/26
ip -6 route del unreachable 2001:db8:b2::/48
expect_eventually "the IPv4 blackhole is withdrawn" 5 fib_lacks 198.51.100.77/32
expect_eventually "the IPv6 blackhole is withdrawn" 5 fib_lacks 2001:db8:b1::77/128
expect_eventually "the unreachable route is withdrawn" 5 fib_lacks 198.51.100.128/26
expect_eventually "the prohibit route is withdrawn" 5 fib_lacks 198.51.100.192/26
expect_eventually "the IPv6 unreachable route is withdrawn" 5 fib_lacks 2001:db8:b2::/48
reaches "IPv4 reaches the peer again" 198.51.100.77
reaches "IPv6 reaches the peer again" 2001:db8:b1::77 -6

section "A floating blackhole behind a daemon's route (an aggregate that must never follow a less specific route)"
ip route add 203.0.112.0/23 via $GA2 dev $TAPA proto bird
ip route add blackhole 203.0.113.0/24 proto static metric 250
expect_eventually "alone, the blackhole is the route in use" 5 fib_discard 203.0.113.0/24
ip route add 203.0.113.0/24 via $GA dev $TAPA proto bird metric 20
expect_eventually "a gateway route with a lower metric takes over" 5 fib_via 203.0.113.0/24 $GA
reaches "traffic follows the gateway route" 203.0.113.9
ip route del 203.0.113.0/24 via $GA dev $TAPA proto bird metric 20
expect_eventually "the gateway route is withdrawn: the blackhole is in use again" 5 fib_discard 203.0.113.0/24
dropped "traffic is dropped rather than sent along the /23" 203.0.113.9
ip route add 203.0.113.0/24 via $GA dev $TAPA proto bird metric 20
expect_eventually "the gateway route returns and takes over again" 5 fib_via 203.0.113.0/24 $GA
ip route del blackhole 203.0.113.0/24 metric 250
settle
fib_via 203.0.113.0/24 $GA && pass "deleting the blackhole it shadows changes nothing" || fail "deleting the shadowed blackhole disturbed the gateway route"
ip route del 203.0.113.0/24; ip route del 203.0.112.0/23

section "A route through a blackhole nexthop object, and the object deleted under it"
ip nexthop add id $NHB blackhole
ip route add 198.51.100.80/32 nhid $NHB proto bird
expect_eventually "the route is imported as a discard route" 5 fib_discard 198.51.100.80/32
dropped "its traffic is dropped" 198.51.100.80
# The kernel removes the route with the object and announces only the object.
ip nexthop del id $NHB
expect_eventually "the object is deleted: the discard route goes with it" 8 fib_lacks 198.51.100.80/32
reaches "and the covering route carries the traffic again" 198.51.100.80

section "A kernel VRF's table belongs to the twins enslaved to it"
ip route add blackhole 198.51.100.77/32 proto bird
ip route add table $KT blackhole 198.51.100.90/32 proto bird
ip -6 route add table $KT blackhole 2001:db8:b3::/48 proto bird
ip route add table $KT unreachable default metric 4278198272
expect_eventually "a blackhole in the VRF's table is a discard route in table blue" 5 fib_discard 198.51.100.90/32 blue
expect_eventually "an IPv6 one too" 5 fib_discard 2001:db8:b3::/48 blue
expect_eventually "a blackhole in the main kernel table is a discard route in table main" 5 fib_discard 198.51.100.77/32
fib_lacks 198.51.100.90/32 && fib_lacks 198.51.100.77/32 blue && pass "neither appears in the other table" || fail "a discard route crossed tables"
# a marker in the VRF's table, to know the default has been looked at
ip route add table $KT 198.51.100.250/32 via $GC dev $TAPC proto bird
wait_for 5 fib_has 198.51.100.250/32 blue || fail "the marker route in the VRF's table was never imported"
fib_lacks 0.0.0.0/0 blue && pass "the VRF's 'unreachable default' is not imported" || fail "the VRF's unreachable default route was imported"
ip route del table $KT 198.51.100.250/32

section "The twin leaves the VRF and joins it again: the discard routes follow"
ip link set "$TAPC" nomaster
expect_eventually "out of the VRF, the main kernel table is ambiguous again: its discard route is withdrawn" 10 fib_lacks 198.51.100.77/32
expect_eventually "and the VRF's table has no twin: its discard route is withdrawn" 10 fib_lacks 198.51.100.90/32 blue
reaches "traffic follows the covering route meanwhile" 198.51.100.77
ip link set "$TAPC" master "$VRF"
expect_eventually "back in the VRF: the main table's discard route returns" 10 fib_discard 198.51.100.77/32
expect_eventually "and the VRF table's" 10 fib_discard 198.51.100.90/32 blue
dropped "traffic is dropped again" 198.51.100.77
ip route del blackhole 198.51.100.77/32

section "FRR: a static Null0 route, the route behind an aggregate"
frr_can() {
	local d
	for d in zebra staticd; do [ -x /usr/lib/frr/$d ] || return 1; done
	id frr >/dev/null 2>&1 || return 1
	[ -r /sys/kernel/security/apparmor/profiles ] && grep -qE "^(zebra|staticd) \(enforce\)" /sys/kernel/security/apparmor/profiles && return 1
	return 0
}
if ! frr_can; then
	info "FRR's zebra and staticd cannot run as an instance of this lab's own here: section skipped"
else
	mkdir -p "$FRR"; chown frr:frr "$FRR"
	printf 'log file %s/zebra.log\n' "$FRR" >"$FRR/zebra.conf"
	cat >"$FRR/staticd.conf" <<EOF
log file $FRR/staticd.log
ip route 192.0.2.64/26 Null0
ip route 192.0.2.128/26 reject
ipv6 route 2001:db8:b9::/48 Null0
EOF
	chown frr:frr "$FRR"/*.conf
	vr() { vtysh --vty_socket "$FRR" "$@" 2>/dev/null; }
	ip route add 192.0.2.0/24 via $GA dev $TAPA proto static
	expect_eventually "a covering route for the aggregate's range is imported" 5 fib_via 192.0.2.0/24 $GA
	/usr/lib/frr/zebra -d -f "$FRR/zebra.conf" -i "$FRR/zebra.pid" -z "$FRR/zserv.api" --vty_socket "$FRR" -P 0 2>"$FRR/zebra.err"
	wait_for 5 test -S "$FRR/zserv.api"
	/usr/lib/frr/staticd -d -f "$FRR/staticd.conf" -i "$FRR/staticd.pid" -z "$FRR/zserv.api" --vty_socket "$FRR" -P 0 2>"$FRR/staticd.err"
	wait_for 5 test -f "$FRR/staticd.pid"
	# The daemons detach: tell the harness, or an aborted lab leaves them
	# running in the root namespace with routes installed.
	for f in "$FRR"/*.pid; do [ -f "$f" ] && _PIDS+=("$(cat "$f")"); done
	if [ -f "$FRR/zebra.pid" ] && [ -f "$FRR/staticd.pid" ]; then
		expect_eventually "FRR's Null0 route is in the kernel as a blackhole" 15 sh -c "ip route show type blackhole | grep -q '^blackhole 192.0.2.64/26'"
		expect_eventually "IPv4 Null0 route: a discard route" 5 fib_discard 192.0.2.64/26
		expect_eventually "IPv4 reject route: a discard route" 5 fib_discard 192.0.2.128/26
		expect_eventually "IPv6 Null0 route: a discard route" 5 fib_discard 2001:db8:b9::/48
		rib_discard 192.0.2.64/26 lcp && pass "it is a discard candidate from source lcp" || fail "FRR's Null0 route is not a discard from source lcp"
		dropped "IPv4: the aggregate's range is dropped" 192.0.2.70
		dropped "IPv6: the aggregate's range is dropped" 2001:db8:b9::9 -6
		reaches "IPv4: outside it, the covering route still carries traffic" 192.0.2.9
		vr -c 'configure terminal' -c 'no ip route 192.0.2.64/26 Null0' -c 'no ipv6 route 2001:db8:b9::/48 Null0'
		expect_eventually "FRR removes the IPv4 Null0 route: the discard route is withdrawn" 8 fib_lacks 192.0.2.64/26
		expect_eventually "FRR removes the IPv6 Null0 route: the discard route is withdrawn" 8 fib_lacks 2001:db8:b9::/48
		reaches "IPv4: the range follows the covering route again" 192.0.2.70
	else
		fail "FRR did not start"; cat "$FRR"/*.err 2>/dev/null | sed 's/^/  /'
	fi
	frr_stop
fi

section "Healthy"
kill -0 "$DPID" 2>/dev/null && pass "the daemon is running" || fail "the daemon exited"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ "$(grep -c 'are not imported from this kernel table' "$LASTLOG")" -le 2 ] && pass "the ambiguous-table warning was logged once per time it became true" \
  || fail "the ambiguous-table warning repeats: $(grep -c 'are not imported from this kernel table' "$LASTLOG") times"
finish
