#!/usr/bin/env bash
# 487 - Two kernel routes for one prefix: a floating static beside a daemon's
# route.
#
# Linux keys a route by table, prefix and metric, and forwards on the one with
# the lowest metric. A static route at metric 100 beside a daemon's at metric
# 20 is the ordinary way to keep a backup path. linux-cp imported whichever
# route was notified last, so:
#
#   - the backup added after the daemon's route took the traffic, though the
#     kernel went on preferring the daemon's
#   - deleting either route withdrew the prefix while the kernel still
#     forwarded on the other
#   - the re-read after a silent kernel change had the same flaw
#
#   peer A 10.0.0.2 .3, 2001:db8:0:a::2 --e487a [linux-cp]--            --e487b [linux-cp]-- host 10.0.1.2
#   peer B 10.0.2.2,    2001:db8:0:c::2 --e487c [linux-cp]-- Teraplane
#
# Each case is shown the way an operator meets it: the host sends packets, and
# the two peers count which of them the packets reach. Route prefixes are from
# the documentation ranges, because the twins (and so these routes) live in
# the root namespace.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
T=e487
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"; TAPB="lcp-${T}b"; TAPC="lcp-${T}c"
GA=10.0.0.2; GA2=10.0.0.3; GC=10.0.2.2
G6A=2001:db8:0:a::2; G6C=2001:db8:0:c::2
P=198.51.100.0/28; D=198.51.100.9
P2=198.51.100.16/28
P3=198.51.100.32/28; D3=198.51.100.41
P4=198.51.100.48/28
P6=2001:db8:a1::/48; D6=2001:db8:a1::9
# A nexthop object is made and deleted only to have the kernel announce one:
# that is what makes linux-cp read the routes again. The id is host-wide, so it
# sits far above anything a routing daemon on this host counts up to.
NHX=4186000487
nh_mine() { ip nexthop show id "$1" 2>/dev/null | grep -q "dev lcp-${T}"; }
lab_clean() { ip route del $P4 2>/dev/null; nh_mine $NHX && ip nexthop del id $NHX 2>/dev/null; return 0; }
lab_clean
trap 'lab_clean; _cleanup; exit 143' INT TERM
trap 'lab_clean; _cleanup' EXIT

strip() { sed 's/\x1b\[[0-9;]*m//g'; }
fib() { rc "$SOCK" show routes 2>/dev/null | strip; }
fib_line() { fib | awk -v p="$1" '$1==p'; }
fib_has() { [ -n "$(fib_line "$1")" ]; }
fib_lacks() { ! fib_has "$1"; }
# The next-hop column is one hop, or `hop@weight, hop (ecmp)`.
fib_via() { fib_line "$1" | grep -qE "[ ,]${2//./\\.}([ ,@]|\$)"; }
rib_cands() { rc "$SOCK" show rib 2>/dev/null | strip | awk -v p="$1" '$1==p' | grep -c lcp; }
# arrivals <peer-ns> <dst> [-6] : how many of three packets the host sends to
# dst reach that peer.
arrivals() {
	local ns=$1 dst=$2 fam=${3:-} f="$RUNDIR/arr.pcap" proto=icmp
	[ "$fam" = -6 ] && proto=icmp6
	rm -f "$f"
	capture "$ns" eth0 "$proto and dst host $dst" "$f"
	innns $T-h ping $fam -c3 -i0.2 -W1 "$dst" >/dev/null 2>&1
	sleep 0.3; stop_capture
	tcpdump -nr "$f" 2>/dev/null | wc -l
}
# goes_to <desc> <A|B> <dst> [-6] : the packets reach that peer and not the other.
goes_to() {
	local d=$1 to=$2 dst=$3 fam=${4:-} yes no y n
	if [ "$to" = A ]; then yes=$T-pa; no=$T-pc; else yes=$T-pc; no=$T-pa; fi
	y=$(arrivals $yes "$dst" $fam); n=$(arrivals $no "$dst" $fam)
	if [ "$y" -ge 2 ] && [ "$n" -eq 0 ]; then pass "$d (peer $to got $y of 3 packets, the other peer 0)"
	else fail "$d (peer $to got $y of 3 packets, the other peer $n)"; fi
}
one_cand() {
	local n; n=$(rib_cands "$1")
	[ "$n" -eq 1 ] && pass "$2" || { fail "$2 (the RIB holds $n linux-cp candidates)"; rc "$SOCK" show rib | strip | awk -v p="$1" '$1==p' | sed 's/^/    /'; }
}

section "Topology: two peers and a host, each on its own linux-cp interface"
nsadd $T-pa; vlink ${T}a $T-pa eth0
innns $T-pa ip addr add $GA/24 dev eth0; innns $T-pa ip addr add $GA2/24 dev eth0
innns $T-pa ip -6 addr add $G6A/64 dev eth0 nodad
nsadd $T-pc; vlink ${T}c $T-pc eth0
innns $T-pc ip addr add $GC/24 dev eth0
innns $T-pc ip -6 addr add $G6C/64 dev eth0 nodad
nsadd $T-h; vlink ${T}b $T-h eth0
innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
innns $T-h ip -6 addr add 2001:db8:0:b::2/64 dev eth0 nodad; innns $T-h ip -6 route add default via 2001:db8:0:b::1
# The wire ends are kernel interfaces too, and a packet socket does not take a
# frame away from the kernel: on a host that forwards, Linux would route a
# second copy of every packet over the routes on the twins, and a peer would
# count packets the dataplane never sent. Keep the kernel off them.
for i in ${T}a ${T}b ${T}c; do
	ip link set $i arp off 2>/dev/null
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv6.conf.$i.disable_ipv6=1
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:0:a::1/64; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:0:b::1/64; linux-cp on; }
    ${T}c { driver afpacket; address 10.0.2.1/24; address 2001:db8:0:c::1/64; linux-cp on; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
DPID=$LASTPID
wait_for 6 ip link show "$TAPC"
ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 && ip link show "$TAPC" >/dev/null 2>&1 \
  && pass "the three twins exist ($TAPA, $TAPB, $TAPC)" || { fail "twins missing"; ip -br link | grep lcp- | sed 's/^/  /'; finish; exit 1; }
wait_for 5 ip -6 route show 2001:db8:0:c::/64 dev $TAPC

section "A daemon's route, then a floating static with a worse metric on another interface"
ip route add $P via $GA dev $TAPA proto bgp metric 20
expect_eventually "the daemon's route is imported" 5 fib_via $P $GA
goes_to "traffic follows the daemon's route" A $D
ip route add $P via $GC dev $TAPC proto static metric 100
sleep 1
ip route get $D | grep -qF "via $GA" || fail "setup: the kernel does not prefer the metric 20 route"
fib_via $P $GA && pass "the backup added later did not replace the route in use" \
  || { fail "the backup added later replaced the route in use"; fib_line $P | sed 's/^/    /'; }
one_cand $P "the RIB holds one candidate for the prefix: the route the kernel uses"
goes_to "traffic still follows the daemon's route" A $D

section "Deleting the backup changes nothing"
ip route del $P metric 100
sleep 1
fib_via $P $GA && pass "the prefix is still imported through the daemon's route" \
  || { fail "deleting the backup withdrew or changed the prefix"; fib_line $P | sed 's/^/    /'; }
goes_to "traffic still follows the daemon's route" A $D

section "The daemon withdraws its route: the backup takes over"
ip route add $P via $GC dev $TAPC proto static metric 100
sleep 0.5
ip route del $P metric 20
expect_eventually "the prefix moves to the backup route" 5 fib_via $P $GC
kernel_via() { ip route get $D 2>/dev/null | grep -qF "via $1"; }
kernel_via $GC || fail "setup: the kernel is not forwarding on the backup"
goes_to "traffic moves to the backup path" B $D

section "The daemon's route returns: it is preferred again"
ip route add $P via $GA dev $TAPA proto bgp metric 20
expect_eventually "the prefix moves back to the daemon's route" 5 fib_via $P $GA
one_cand $P "the RIB holds one candidate again"
goes_to "traffic moves back" A $D

section "The kernel's routes are read again: the lower metric is still the one in use"
# Linux removes the routes of a deleted nexthop object without a route
# notification, so that route going from the dataplane shows the re-read ran.
if ip nexthop add id $NHX via $GA dev $TAPA 2>/dev/null && ip route add $P4 nhid $NHX proto static 2>/dev/null; then
	wait_for 5 fib_has $P4
	ip nexthop del id $NHX
	expect_eventually "a nexthop object deleted: linux-cp read the kernel's routes again" 10 fib_lacks $P4
	fib_via $P $GA && pass "after the re-read the prefix is still on the metric 20 route" \
	  || { fail "the re-read moved the prefix off the route the kernel uses"; fib_line $P | sed 's/^/    /'; }
	one_cand $P "and the RIB still holds one candidate"
	goes_to "traffic still follows the daemon's route" A $D
	ip route del $P metric 20
	expect_eventually "the backup is still known after the re-read: it takes over" 5 fib_via $P $GC
	goes_to "traffic moves to the backup path" B $D
	ip route add $P via $GA dev $TAPA proto bgp metric 20
	expect_eventually "and back to the daemon's route" 5 fib_via $P $GA
else
	info "this kernel or iproute2 has no nexthop objects; skipping"
fi

section "The interface of the route in use goes down in Linux: the backup takes over"
ip link set $TAPA down
ip route show $P | grep -q "metric 20" && fail "setup: the kernel kept the metric 20 route across link down"
expect_eventually "the prefix moves to the backup route" 8 fib_via $P $GC
goes_to "traffic moves to the backup path" B $D
ip link set $TAPA up
sleep 1
ip route add $P via $GA dev $TAPA proto bgp metric 20
expect_eventually "interface up and the daemon's route back: it is preferred again" 8 fib_via $P $GA
goes_to "traffic moves back" A $D
ip route del $P metric 20; ip route del $P metric 100
expect_eventually "both routes deleted: the prefix is gone" 5 fib_lacks $P

section "Two routes of one daemon at two metrics, on one interface"
ip route add $P2 via $GA2 dev $TAPA proto bgp metric 50
ip route add $P2 via $GA dev $TAPA proto bgp metric 20
expect_eventually "the lower metric added second wins" 5 fib_via $P2 $GA
ip route del $P2 metric 20
expect_eventually "it is deleted: the other route is used" 5 fib_via $P2 $GA2
ip route add $P2 via $GA dev $TAPA proto bgp metric 20
expect_eventually "it returns: it is used again" 5 fib_via $P2 $GA
ip route del $P2 metric 50
sleep 1
fib_via $P2 $GA && pass "the higher metric deleted: nothing changes" || { fail "deleting the higher metric changed the prefix"; fib_line $P2 | sed 's/^/    /'; }
ip route del $P2 metric 20
expect_eventually "the last route deleted: the prefix is gone" 5 fib_lacks $P2

section "A backup that is a multipath route comes back whole"
ip route add $P3 via $GA dev $TAPA proto bgp metric 20
ip route add $P3 proto static metric 100 nexthop via $GA2 dev $TAPA weight 3 nexthop via $GC dev $TAPC weight 1
expect_eventually "the daemon's route is the one in use" 5 fib_via $P3 $GA
both() { fib_via $P3 $GA2 && fib_via $P3 $GC; }
both && fail "the multipath backup is in use beside the daemon's route"
ip route del $P3 metric 20
expect_eventually "the daemon withdraws: both hops of the backup are installed" 5 both
y=$(arrivals $T-pa $D3); n=$(arrivals $T-pc $D3)
[ $((y + n)) -ge 2 ] && pass "traffic follows the backup ($y packets at peer A, $n at peer B)" \
  || fail "traffic does not follow the backup ($y packets at peer A, $n at peer B)"
ip route del $P3 metric 100
expect_eventually "the backup deleted: the prefix is gone" 5 fib_lacks $P3

section "IPv6"
ip -6 route add $P6 via $G6C dev $TAPC proto static metric 100
expect_eventually "the backup alone is imported" 5 fib_via $P6 $G6C
ip -6 route add $P6 via $G6A dev $TAPA proto bgp metric 20
expect_eventually "the daemon's better route arrives: it is preferred" 5 fib_via $P6 $G6A
one_cand $P6 "the RIB holds one candidate for the prefix"
goes_to "traffic follows the daemon's route" A $D6 -6
ip -6 route del $P6 metric 20
expect_eventually "the daemon withdraws: the backup takes over" 5 fib_via $P6 $G6C
goes_to "traffic moves to the backup path" B $D6 -6
ip -6 route del $P6 metric 100
expect_eventually "the backup deleted: the prefix is gone" 5 fib_lacks $P6

section "The daemon is still healthy"
kill -0 $DPID 2>/dev/null && pass "teraplane is running" || fail "teraplane exited"
grep -qiE 'panic|fatal error|DATA RACE' "$LASTLOG" && { fail "the daemon log holds a panic or a race"; grep -iE 'panic|fatal error|DATA RACE' "$LASTLOG" | head -5 | sed 's/^/    /'; } \
  || pass "no panic in the daemon log"
finish
