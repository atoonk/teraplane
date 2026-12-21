#!/usr/bin/env bash
# 525 - Followers on a VLAN, on an IRB and on an LACP bond, led from a VLAN.
#
#                 server eth0.10  192.0.2.10, 2001:db8:1::10
#                   |
#            ---------------- uplink trunk, VLAN 10 (VRID 10, the one followed)
#             |            |
#           r1 (200)     r2 (100)
#             |            |
#      three LANs, none with an address of a router's own:
#        lan1  VLAN 100 of a trunk port   VRID 21  198.51.100.1/24  2001:db8:21::1/64
#        lan2  an IRB over a bridge       VRID 22  203.0.113.1/24   2001:db8:22::1/64
#        lan3  an LACP bond of two links  VRID 23  198.18.23.1/24   2001:db8:23::1/64
#      each with one host.
#
# What it holds Teraplane to:
#   - a virtual router on a VLAN can be followed (`follow <port>.10 vrrp 10`),
#     and a follower works on a VLAN, on an IRB unit and on a bond;
#   - all three are Active with the uplink, each sends its gratuitous ARP and
#     neighbor advertisements in the form of its LAN: tagged on the VLAN, once
#     on the bond (not a copy a member), from the virtual MAC on the IRB;
#   - no LAN of a follower ever carries a VRRP advertisement;
#   - every host reaches the server and every other host, IPv4 and IPv6;
#   - the Active Router stops: all three LANs move with the uplink and every
#     host has a gateway again in the Backup's skew time; the router starts
#     again and preempts on all of them;
#   - the bond of the Active Router loses its bundle while its links stay up:
#     that follower alone is out (init, link down), the others stay.
#
# Routing follows the bundle with an up hold (one second), and VRRP follows
# the raw bundle with none: a follower on the bond is Active as soon as the
# bundle forms, and the bond's two subnets enter the RIB a hold later. So the
# subnets are waited for, not read the moment VRRP says Active, and host 3
# (behind the bond) can lose up to a hold's worth of pings when r1 returns.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e525
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
SRV4=192.0.2.10 SRV6=2001:db8:1::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"
VFT="($VF) or (vlan and ($VF))"
AF="vrrp or (ip6 proto 112)"; AFT="($AF) or (vlan and ($AF))"
kbond_need

# lanhost <ns> <port> <bridge> <vid|-> <cidr4> <gw4> <cidr6> <gw6>
lanhost() {
	local ns="$1" port="$2" br="$3" vid="$4" dev=eth0
	nsadd "$ns"
	ip -n $T-sw link add "$port" type veth peer name eth0 netns "$ns"
	ip -n $T-sw link set "$port" master "$br"
	ip -n $T-sw link set "$port" up
	innns "$ns" ethtool -K eth0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
	innns $T-sw ethtool -K "$port" tx off rx off rxvlan off txvlan off >/dev/null 2>&1
	ip -n "$ns" link set eth0 up
	if [ "$vid" != - ]; then
		innns "$ns" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
		ip -n "$ns" link add link eth0 name "eth0.$vid" type vlan id "$vid"
		ip -n "$ns" link set "eth0.$vid" up
		dev=eth0.$vid
	fi
	ip -n "$ns" addr add "$5" dev $dev
	ip -n "$ns" route add default via "$6"
	ip -n "$ns" -6 addr add "$7" dev $dev nodad
	ip -n "$ns" -6 route add default via "$8"
}

section "Topology"
vrswitch $T-sw lan0 lan1 lan2 lan3
for r in a b; do
	vrport ${T}${r}0 $T-sw ${r}0 lan0
	vrport ${T}${r}1 $T-sw ${r}1 lan1
	vrport ${T}${r}2 $T-sw ${r}2 lan2
	mlink ${T}${r}3 $T-sw ${r}3; ip link set ${T}${r}3 arp off
	mlink ${T}${r}4 $T-sw ${r}4; ip link set ${T}${r}4 arp off
	for p in ${r}0 ${r}1; do innns $T-sw ethtool -K $p rxvlan off txvlan off >/dev/null 2>&1; done
	kbond $T-sw p$r - "lacp_rate fast" ${r}3 ${r}4
	ip -n $T-sw link set p$r master lan3
done
lanhost $T-s s0 lan0 10 $SRV4/24 192.0.2.1 $SRV6/64 2001:db8:1::1
lanhost $T-h1 h1 lan1 100 198.51.100.10/24 198.51.100.1 2001:db8:21::10/64 2001:db8:21::1
lanhost $T-h2 h2 lan2 - 203.0.113.10/24 203.0.113.1 2001:db8:22::10/64 2001:db8:22::1
lanhost $T-h3 h3 lan3 - 198.18.23.10/24 198.18.23.1 2001:db8:23::10/64 2001:db8:23::1
conf() { # <file> <name> <port letter> <host part> <leader settings>
	local f="follow ${T}${3}0.10 vrrp 10;"
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 {
        driver afpacket;
        vlan 10 {
            address 192.0.2.$4/24;
            address 2001:db8:1::$4/64;
            vrrp 10 { address 192.0.2.1; address 2001:db8:1::1; $5 }
        }
    }
    ${T}${3}1 {
        driver afpacket;
        vlan 100 { vrrp 21 { address 198.51.100.1/24; address 2001:db8:21::1/64; $f } }
    }
    ${T}${3}2 { driver afpacket; bridge-domain bd1; }
    ${T}${3}3 { driver afpacket; }
    ${T}${3}4 { driver afpacket; }
    bond0 {
        bond { member ${T}${3}3; member ${T}${3}4; lacp active; lacp-rate fast; }
        vrrp 23 { address 198.18.23.1/24; address 2001:db8:23::1/64; $f }
    }
    irb {
        unit 1 { vrrp 22 { address 203.0.113.1/24; address 2001:db8:22::1/64; $f } }
    }
}
bridge-domains {
    bd1 { l3-interface irb.1; }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/r1.conf" r1 a 2 "priority 200;"
conf "$RUNDIR/r2.conf" r2 b 3 ""
# vr2 <socket> <interface> <vrid> <state> : both families of one virtual router
vr2() { vr_is "$1" "$2" "$3" ipv4 state "$4" && vr_is "$1" "$2" "$3" ipv6 state "$4"; }
# all <socket> <port letter> <state> : the leader and the three followers
all() {
	vr2 "$1" ${T}${2}0.10 10 "$3" && vr2 "$1" ${T}${2}1.100 21 "$3" && vr2 "$1" irb.1 22 "$3" && vr2 "$1" bond0 23 "$3"
}
bundled() {
	lacp_is "$1" bond0 ${T}${2}3 state distributing && lacp_is "$1" bond0 ${T}${2}4 state distributing &&
		kbond_bundled $T-sw p$2 ${2}3 && kbond_bundled $T-sw p$2 ${2}4
}
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
routes() { rc "$1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# subnets <socket> : how many of the six subnets the followers bring are
# connected routes
subnets() { routes "$1" | grep -cE "^(198\.51\.100\.0/24|203\.0\.113\.0/24|198\.18\.23\.0/24|2001:db8:2[123]::/64) +connected "; }

# Every advertisement on the followers' LANs during the whole lab.
capture $T-sw lan0 "$AFT" "$RUNDIR/lan0-adv.pcap"; CAPS=$_CAP_PID
for l in 1 2 3; do capture $T-sw lan$l "$AFT" "$RUNDIR/lan$l-adv.pcap"; CAPS="$CAPS $_CAP_PID"; done

section "r1 alone: the three followers are Active with the uplink's VLAN"
capture $T-h1 eth0 "$VFT" "$RUNDIR/h1.pcap"; C1=$_CAP_PID
capture $T-h2 eth0 "$VF" "$RUNDIR/h2.pcap"; C2=$_CAP_PID
capture $T-h3 eth0 "$VF" "$RUNDIR/h3.pcap"; C3=$_CAP_PID
capture $T-sw a3 "-Q in $VF" "$RUNDIR/a3.pcap"; C4=$_CAP_PID
capture $T-sw a4 "-Q in $VF" "$RUNDIR/a4.pcap"; C5=$_CAP_PID
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
expect_eventually "r1's bond has its bundle" 10 bundled "$S1" a
wait_for 10 all "$S1" a active && pass "r1 is Active in all eight virtual routers" || { fail "r1 is not Active in all"; rc "$S1" show vrrp 2>&1 | head -12; }
[ "$(vr_field "$S1" irb.1 22 ipv4 follows)" = "${T}a0.10 vrrp 10" ] && pass "show vrrp names the VLAN followed" || fail "follows: [$(vr_field "$S1" irb.1 22 ipv4 follows)]"
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
six() { [ "$(subnets "$1")" = 6 ]; }
expect_eventually "the six subnets are connected routes of r1 (the bond's after its up hold)" 3 six "$S1"
sleep 0.4
kill $C1 $C2 $C3 $C4 $C5 2>/dev/null; wait $C1 $C2 $C3 $C4 $C5 2>/dev/null
atleast() { [ "$2" -ge "$3" ] && pass "$1 ($2)" || fail "$1: [$2], want at least $3"; }
# announce <what> <file> <vlan> <vrid hex> <v4> <v6> : a gratuitous ARP and a
# neighbor advertisement for the address, in the form of that LAN
announce() {
	local m4=00:00:5e:00:01:$4 m6=00:00:5e:00:02:$4 n
	n=$(grep -cE " arp $m4 > ff:ff:ff:ff:ff:ff vlan=$3 op=request sender=$5,$m4 target=$5,$m4 gratuitous$" "$2")
	atleast "$1: a gratuitous ARP for $5 from $m4, vlan=$3" "$n" 1
	n=$(grep -cE " na $m6 > 33:33:00:00:00:01 vlan=$3 $6 > ff02::1 hlim=255 target=$6 flags=R-O tlla=$m6$" "$2")
	atleast "$1: a neighbor advertisement for $6 from $m6" "$n" 1
	n=$(grep -cE " na $m6 > 33:33:00:00:00:01 vlan=$3 fe80::200:5eff:fe00:2$4 > ff02::1 " "$2")
	atleast "$1: and for the virtual link-local address" "$n" 1
	n=$(grep -c " advert " "$2")
	is "$1: no advertisement" "$n" 0
}
vdump "$RUNDIR/h1.pcap" >"$RUNDIR/h1.txt"; vdump "$RUNDIR/h2.pcap" >"$RUNDIR/h2.txt"; vdump "$RUNDIR/h3.pcap" >"$RUNDIR/h3.txt"
announce "VLAN" "$RUNDIR/h1.txt" 100 15 198.51.100.1 2001:db8:21::1
n=$(grep -c " vlan=- " "$RUNDIR/h1.txt"); is "VLAN: nothing left the trunk port untagged" "$n" 0
announce "IRB" "$RUNDIR/h2.txt" - 16 203.0.113.1 2001:db8:22::1
announce "bond" "$RUNDIR/h3.txt" - 17 198.18.23.1 2001:db8:23::1
n3=$(vdump "$RUNDIR/a3.pcap" | grep -c " gratuitous$"); n4=$(vdump "$RUNDIR/a4.pcap" | grep -c " gratuitous$")
{ [ $((n3 + n4)) -ge 1 ] && { [ "$n3" = 0 ] || [ "$n4" = 0 ]; }; } && pass "bond: the gratuitous ARPs left on one member, not on both ($n3 and $n4)" ||
	fail "bond: gratuitous ARPs on the members: $n3 and $n4, want all on one"

section "every host uses its gateway"
for h in 1 2 3; do
	expect_ping "host $h -> server" $T-h$h $SRV4
	expect_ping6 "host $h -> server, IPv6" $T-h$h $SRV6
done
expect_ping "VLAN host -> IRB host" $T-h1 203.0.113.10
expect_ping6 "IRB host -> bond host, IPv6" $T-h2 2001:db8:23::10
expect_ping "bond host -> VLAN host" $T-h3 198.51.100.10
expect_ping "bond host -> its gateway address" $T-h3 198.18.23.1
expect_ping6 "IRB host -> its gateway address, IPv6" $T-h2 2001:db8:22::1
gw() { innns "$1" ip -4 neigh show "$2" | awk '{print $5}'; }
is "the VLAN host's gateway is the virtual MAC of VRID 21" "$(gw $T-h1 198.51.100.1)" 00:00:5e:00:01:15
is "the IRB host's, of VRID 22" "$(gw $T-h2 203.0.113.1)" 00:00:5e:00:01:16
is "the bond host's, of VRID 23" "$(gw $T-h3 198.18.23.1)" 00:00:5e:00:01:17

section "r2 joins: Backup everywhere, no route to any of the LANs"
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
expect_eventually "r2's bond has its bundle" 10 bundled "$S2" b
sleep 5
all "$S2" b backup && pass "r2 is Backup in all eight" || { fail "r2 is not Backup in all"; rc "$S2" show vrrp 2>&1 | head -12; }
all "$S1" a active && pass "r1 is still Active in all eight" || fail "r1 moved"
is "r2 has none of the six subnets" "$(subnets "$S2")" 0

section "the Active Router stops (SIGTERM): all three LANs move with the uplink"
for h in 1 2 3; do pingloss $T-h$h $SRV4 4 "$RUNDIR/ping.h$h"; pingloss $T-h$h $SRV6 4 "$RUNDIR/ping6.h$h"; done
capture $T-h1 eth0 "$VFT" "$RUNDIR/h1b.pcap"; C1=$_CAP_PID
capture $T-h2 eth0 "$VF" "$RUNDIR/h2b.pcap"; C2=$_CAP_PID
capture $T-h3 eth0 "$VF" "$RUNDIR/h3b.pcap"; C3=$_CAP_PID
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all eight, milliseconds after the signal" "$(ms_since "$T0")" 600 1600
is "r2 has the six subnets" "$(subnets "$S2")" 6
for h in 1 2 3; do
	lost_pings "$RUNDIR/ping.h$h"; between "host $h: pings lost of one every 20 ms" "$LOST" 20 80
	lost_pings "$RUNDIR/ping6.h$h"; between "host $h: and over IPv6" "$LOST" 20 80
done
kill $C1 $C2 $C3 2>/dev/null; wait $C1 $C2 $C3 2>/dev/null
atleast "VLAN: r2's gratuitous ARP, tagged" "$(vcount "$RUNDIR/h1b.pcap" " arp 00:00:5e:00:01:15 > .* vlan=100 .* gratuitous$")" 1
atleast "IRB: r2's gratuitous ARP" "$(vcount "$RUNDIR/h2b.pcap" " arp 00:00:5e:00:01:16 > .* vlan=- .* gratuitous$")" 1
atleast "bond: r2's gratuitous ARP" "$(vcount "$RUNDIR/h3b.pcap" " arp 00:00:5e:00:01:17 > .* vlan=- .* gratuitous$")" 1
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"

section "r1 starts again and preempts on all of them"
for h in 1 2 3; do pingloss $T-h$h $SRV4 9 "$RUNDIR/pingb.h$h"; done
rm -f "$S1"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
wait_for 12 all "$S1" a active && pass "r1 is Active in all eight" || { fail "r1 is not Active in all"; rc "$S1" show vrrp 2>&1 | head -12; }
expect_eventually "r2 is Backup in all eight" 3 all "$S2" b backup
is "r2 has none of the six subnets" "$(subnets "$S2")" 0
for h in 1 2; do lost_pings "$RUNDIR/pingb.h$h"; between "host $h: pings lost over the restart" "$LOST" 0 10; done
# r1's uplink leader preempts as soon as it may; r1 routes back to host 3 only
# once its bond is eligible, the bundle plus the one-second up hold (50 pings
# at 20 ms) later. What host 3 loses is the part of that hold r1 is Active
# for: 6 and 12 in two runs.
lost_pings "$RUNDIR/pingb.h3"; between "host 3: pings lost over the restart, at most the bond's up hold" "$LOST" 0 60

section "r1's bond loses its bundle, links up: only that follower is out"
# The switch stops sending LACPDUs to r1 on both members.
innns $T-sw bash -c 'for m in a3 a4; do tc qdisc add dev $m clsact; tc filter add dev $m egress protocol 0x8809 matchall action drop; done'
expect_eventually "r1's follower on the bond is out (init)" 8 vr2 "$S1" bond0 23 init
expect_show "show vrrp says it is the link" "$S1" "bond0 +23 +ipv4 +init \(link down\)" -- show vrrp
vr2 "$S1" ${T}a1.100 21 active && vr2 "$S1" irb.1 22 active && vr2 "$S1" ${T}a0.10 10 active && pass "the leader and the other two followers stay Active" || fail "others moved: $(rc "$S1" show vrrp 2>&1 | head -12)"
is "r1 has four of the six subnets left" "$(subnets "$S1")" 4
expect_ping "VLAN host -> server still" $T-h1 $SRV4
expect_ping6 "IRB host -> server still, IPv6" $T-h2 $SRV6
innns $T-sw bash -c 'for m in a3 a4; do tc qdisc del dev $m clsact; done'
expect_eventually "LACP back: the follower on the bond is Active again" 10 vr2 "$S1" bond0 23 active
expect_eventually "r1 has the six subnets again (the bond's after its up hold)" 3 six "$S1"
expect_ping "bond host -> server" $T-h3 $SRV4
expect_ping6 "bond host -> server, IPv6" $T-h3 $SRV6

section "no advertisement was ever sent on a follower's LAN"
kill $CAPS 2>/dev/null; wait $CAPS 2>/dev/null
n=$(tcpdump -n -r "$RUNDIR/lan0-adv.pcap" 2>/dev/null | wc -l)
[ "$n" -ge 40 ] && pass "the uplink carried $n advertisements" || fail "the uplink carried $n advertisements: the capture does not see them"
for l in 1 2 3; do
	is "lan$l carried none" "$(tcpdump -n -r "$RUNDIR/lan$l-adv.pcap" 2>/dev/null | wc -l)" 0
done
grep -l "command not found" "$RUNDIR"/*.log 2>/dev/null | head -1 | grep -q . && fail "a command of the lab was not found" || pass "every command of the lab ran"

finish
