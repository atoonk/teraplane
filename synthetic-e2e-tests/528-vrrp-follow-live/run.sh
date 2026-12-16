#!/usr/bin/env bash
# 528 - A following virtual router added, changed and removed by commit, and
#       `track` for the LAN it is on.
#
#                 server 192.0.2.10, 2001:db8:1::10
#                   |
#            ---------------- uplink LAN (VRID 10: 192.0.2.1, 2001:db8:1::1)
#             |            |
#        r1 .2 (200)    r2 .3 (100)      priority in brackets
#             |            |
#            ---------------- inside LAN (VRID 20, follows VRID 10)
#                   |          198.51.100.1/24 and 2001:db8:2::1/64
#                 host 198.51.100.10, 2001:db8:2::10
#
# Both routers start with the uplink's virtual router alone. Everything about
# the inside LAN arrives by commit, on running routers.
#
# What it holds Teraplane to:
#   - a following virtual router committed on the Backup is Backup, and
#     brings no route; committed on the Active Router it is Active at once:
#     it announces the gateway (one gratuitous ARP, one neighbor
#     advertisement, from its virtual MAC), the subnet is a connected route,
#     and the hosts have a gateway. No port restarts, and the uplink's
#     virtual router does not move;
#   - a second address with its own subnet, added by commit: announced, routed
#     and reachable; deleted by commit: its route is gone and nothing answers
#     for it, while the first is untouched;
#   - what cannot work is refused in words on a running router, and nothing
#     changes: deleting the virtual router that is followed, a priority on the
#     follower, an address with no prefix length;
#   - the limit of lab 524 answered: the uplink's virtual router tracks the
#     inside interface. The inside link of the Active Router fails, the
#     uplink is told on the wire (priority 0), and the other router has both
#     LANs after its skew time. The link returns: r1 preempts, and almost
#     nothing is lost;
#   - the inside link of the Backup fails: it leaves the uplink's virtual
#     router too (it could not serve the inside LAN), the Active Router is
#     not disturbed, and no ping is lost;
#   - the following virtual router deleted by commit on the Active Router: the
#     subnet's route is gone, the gateway stops answering, the uplink's
#     virtual router does not move, and it can now be deleted itself;
#   - through all of it no VRRP advertisement is sent on the inside LAN.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e528
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=198.51.100.1 VIP6=2001:db8:2::1
VMAC4=00:00:5e:00:01:14 VMAC6=00:00:5e:00:02:14
H4=198.51.100.10 H6=2001:db8:2::10
SRV4=192.0.2.10 SRV6=2001:db8:1::10
A0=${T}a0 A1=${T}a1 B0=${T}b0 B1=${T}b1
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport $A0 $T-sw a0 lan0
vrport $A1 $T-sw a1 lan1
vrport $B0 $T-sw b0 lan0
vrport $B1 $T-sw b1 lan1
vrhost $T-s $T-sw s0 lan0 $SRV4/24 192.0.2.1 $SRV6/64 2001:db8:1::1
vrhost $T-h $T-sw h0 lan1 $H4/24 $VIP4 $H6/64 $VIP6
innns $T-h ip addr add 203.0.113.10/24 dev eth0
conf() { # <file> <name> <port letter> <host part> <leader settings>
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 {
        driver afpacket;
        address 192.0.2.$4/24;
        address 2001:db8:1::$4/64;
        vrrp 10 { address 192.0.2.1; address 2001:db8:1::1; $5 }
    }
    ${T}${3}1 {
        driver afpacket;
    }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/r1.conf" r1 a 2 "priority 200;"
conf "$RUNDIR/r2.conf" r2 b 3 ""
up() { vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3"; }
inside() { vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"; }
all() { up "$@" && inside "$@"; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
loss() { lost_pings "$2"; between "$1" "$LOST" "$3" "$4"; }
stopcap() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
routes() { rc "$1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# connected <socket> <prefix ERE> : the prefix is an active connected route on the inside port
connected() { routes "$1" | grep -qE "^$2 +connected .* ${T}[ab]1 +active"; }
has_subnet() { connected "$1" '198\.51\.100\.0/24' && connected "$1" '2001:db8:2::/64'; }
no_subnet() { ! routes "$1" | grep -qE "198\.51\.100\.|2001:db8:2::|203\.0\.113\."; }
became() { vr_field "$1" "$2" "$3" ipv4 counters.becameActive; }
# apply <socket> <what> <set|delete> <path...> ... : changes separated by --, one commit
apply() {
	local s=$1 d=$2 cmd=(); shift 2
	for w in "$@" --; do
		if [ "$w" = -- ]; then
			rc "$s" "${cmd[@]}" >"$RUNDIR/set.out" 2>&1 || { fail "$d: ${cmd[*]} failed: $(head -2 "$RUNDIR/set.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
			cmd=()
		else cmd+=("$w"); fi
	done
	rc "$s" show diff >"$RUNDIR/plan.out" 2>&1 || { fail "$d: show diff failed: $(head -2 "$RUNDIR/plan.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
	rc "$s" commit >"$RUNDIR/commit.out" 2>&1 || { fail "$d: commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
	grep -q vrrp "$RUNDIR/plan.out" && ! grep -q "port restart" "$RUNDIR/plan.out" && pass "$d: committed, and the plan names no port restart" ||
		{ fail "$d: the plan is not a change to vrrp alone"; sed 's/^/    /' "$RUNDIR/plan.out"; }
}
# refused <what> <message ERE> <set|delete> <path...> : neither the edit nor the commit may take it
refused() {
	local d=$1 re=$2 out; shift 2
	out=$(rc "$S1" "$@" 2>&1 && rc "$S1" commit 2>&1)
	local rcode=$?
	rc "$S1" discard >/dev/null 2>&1
	if [ $rcode = 0 ]; then fail "$d: accepted"
	elif grep -qE -- "$re" <<<"$out"; then pass "$d: refused, \"$(grep -oE -- "$re" <<<"$out" | head -1)\""
	else fail "$d: refused, but with [$(head -2 <<<"$out")], want /$re/"; fi
}
follower() { # <port letter> : the set commands of the following virtual router
	echo set interfaces ${T}${1}1 vrrp 20 address $VIP4/24 -- set interfaces ${T}${1}1 vrrp 20 address $VIP6/64 -- set interfaces ${T}${1}1 vrrp 20 follow ${T}${1}0 vrrp 10
}

capture $T-sw lan1 "vrrp or (ip6 proto 112)" "$RUNDIR/lan1-adverts.pcap"; CAPL1=$_CAP_PID
capture $T-sw lan0 "vrrp or (ip6 proto 112)" "$RUNDIR/lan0-adverts.pcap"; CAPL0=$_CAP_PID

section "two routers with the uplink's virtual router alone"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
wait_for 10 up "$S1" a active
up "$S1" a active && up "$S2" b backup && pass "r1 is Active on the uplink, r2 Backup" || fail "uplink: $(rc "$S1" show vrrp 2>&1 | head -4)"
expect_noping "the host has no gateway yet" $T-h $SRV4
innns $T-h ip neigh flush dev eth0

section "the following virtual router is committed: on the Backup first, then on the Active Router"
apply "$S2" "r2" $(follower b)
sleep 1.5
inside "$S2" b backup && pass "on the Backup it is Backup" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
no_subnet "$S2" && pass "and brings no route" || { fail "r2 has routes to the inside LAN"; routes "$S2" | sed 's/^/      /'; }
expect_noping "the host still has no gateway" $T-h $SRV4
innns $T-h ip neigh flush dev eth0
capture $T-h eth0 "$VF" "$RUNDIR/h1.pcap"; CAP=$_CAP_PID
B0C=$(became "$S1" $A0 10)
T0=$(date +%s%N)
apply "$S1" "r1" $(follower a)
wait_for 5 inside "$S1" a active
between "on the Active Router it is Active, milliseconds after the commit began" "$(ms_since "$T0")" 0 1500
has_subnet "$S1" && pass "the inside subnets are connected routes of r1" || { fail "no connected route"; routes "$S1" | sed 's/^/      /'; }
expect_ping "host -> server" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
expect_ping "server -> host" $T-s $H4
sleep 0.3
stopcap $CAP
vdump "$RUNDIR/h1.pcap" >"$RUNDIR/h1.txt"
n=$(grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff .* sender=$VIP4,$VMAC4 .* gratuitous$" "$RUNDIR/h1.txt")
[ "$n" -ge 1 ] && pass "a gratuitous ARP for $VIP4 from the virtual MAC ($n)" || { fail "no gratuitous ARP"; grep " arp " "$RUNDIR/h1.txt" | head -5; }
n=$(grep -cE " na $VMAC6 > .* target=$VIP6 .*flags=R-O" "$RUNDIR/h1.txt")
[ "$n" -ge 1 ] && pass "an unsolicited neighbor advertisement for $VIP6 ($n)" || { fail "no neighbor advertisement"; grep " na " "$RUNDIR/h1.txt" | head -5; }
[ "$(became "$S1" $A0 10)" = "$B0C" ] && up "$S2" b backup && pass "the uplink's virtual router did not move" || fail "the uplink moved: became Active $(became "$S1" $A0 10) times, was $B0C"

section "a second address with its own subnet, added and deleted by commit"
capture $T-h eth0 "arp" "$RUNDIR/h2.pcap"; CAP=$_CAP_PID
apply "$S1" "a second address on r1" set interfaces $A1 vrrp 20 address 203.0.113.1/24
expect_eventually "its subnet is a connected route" 3 connected "$S1" '203\.0\.113\.0/24'
innns $T-h ip neigh flush dev eth0
expect_ping "host -> the new gateway address" $T-h 203.0.113.1
innns $T-s ip route replace 203.0.113.0/24 via 192.0.2.1
expect_ping "server -> the host's address in the new subnet" $T-s 203.0.113.10
[ "$(became "$S1" $A1 20)" = 1 ] && inside "$S1" a active && pass "the follower stayed Active through it (one takeover in all)" || fail "the follower became Active [$(became "$S1" $A1 20)] times"
stopcap $CAP
n=$(vdump "$RUNDIR/h2.pcap" | grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff .* sender=203\.0\.113\.1,$VMAC4 .* gratuitous$")
[ "$n" -ge 1 ] && pass "the new address was announced from the virtual MAC ($n)" || { fail "no gratuitous ARP for 203.0.113.1"; vdump "$RUNDIR/h2.pcap" | head -6; }
apply "$S1" "the second address deleted" delete interfaces $A1 vrrp 20 address 203.0.113.1/24
gone() { ! connected "$S1" '203\.0\.113\.0/24'; }
expect_eventually "its route is gone" 3 gone
innns $T-h ip neigh flush dev eth0
expect_noping "nothing answers for it" $T-h 203.0.113.1
has_subnet "$S1" && pass "the first subnets are untouched" || { fail "the first subnets went with it"; routes "$S1" | sed 's/^/      /'; }
expect_ping "host -> server still" $T-h $SRV4

section "what cannot work is refused on a running router"
refused "deleting the virtual router that is followed" "follow $A0 vrrp 10: there is no such virtual router" delete interfaces $A0 vrrp 10
refused "a priority on the follower" "follow.*priority|priority.*follow" set interfaces $A1 vrrp 20 priority 150
refused "an address with no prefix length on the follower" "prefix length" set interfaces $A1 vrrp 20 address 198.51.100.2
all "$S1" a active && has_subnet "$S1" && pass "r1 is as it was" || fail "after the refusals: $(rc "$S1" show vrrp 2>&1 | head -6)"

section "track: the uplink's virtual router watches the inside interface"
apply "$S1" "track on r1" set interfaces $A0 vrrp 10 track $A1
apply "$S2" "track on r2" set interfaces $B0 vrrp 10 track $B1
sleep 1.2
all "$S1" a active && all "$S2" b backup && pass "nothing moved by it" || fail "after track: $(rc "$S1" show vrrp 2>&1 | head -6)"
capture $T-sw a0 "-Q in vrrp or (ip6 proto 112)" "$RUNDIR/a0in.pcap"; CAP=$_CAP_PID
pingloss $T-h $SRV4 5 "$RUNDIR/ping.in"
pingloss $T-h $SRV6 5 "$RUNDIR/ping6.in"
sleep 1
T0=$(date +%s%N)
innns $T-sw ip link set a1 down
wait_for 5 all "$S2" b active
between "r1's inside link fails: r2 is Active in all four, milliseconds later (its skew time is 609)" "$(ms_since "$T0")" 600 1700
has_subnet "$S2" && pass "r2 has the inside subnets" || { fail "r2 has no connected route"; routes "$S2" | sed 's/^/      /'; }
no_subnet "$S1" && pass "r1 has none" || { fail "r1 still has routes to the inside LAN"; routes "$S1" | sed 's/^/      /'; }
expect_show "r1 names the reason on the uplink" "$S1" "$A0 +10 +ipv4 +init \($A1 down\)" -- show vrrp
loss "pings lost of one every 20 ms (0.61 s is 30)" "$RUNDIR/ping.in" 20 85
loss "  and over IPv6" "$RUNDIR/ping6.in" 20 85
stopcap $CAP
vdump "$RUNDIR/a0in.pcap" >"$RUNDIR/a0in.txt"
n4=$(grep -cE " advert .*prio=0( |$)" "$RUNDIR/a0in.txt")
[ "$n4" = 2 ] && pass "r1 told the uplink: one advertisement at priority 0 per family" || { fail "$n4 advertisements at priority 0 from r1, want 2"; tail -4 "$RUNDIR/a0in.txt"; }
expect_ping "server -> host through r2" $T-s $H4
pingloss $T-h $SRV4 7 "$RUNDIR/ping.back"
pingloss $T-h $SRV6 7 "$RUNDIR/ping6.back"
sleep 0.5
innns $T-sw ip link set a1 up
wait_for 10 all "$S1" a active
expect_eventually "the link returns: r1 preempts in all four, r2 is Backup" 3 all "$S2" b backup
loss "pings lost over the return" "$RUNDIR/ping.back" 0 10
loss "  and over IPv6" "$RUNDIR/ping6.back" 0 10

section "the inside link of the Backup fails: the Active Router is not disturbed"
C1=$(became "$S1" $A0 10)
pingloss $T-h $SRV4 5 "$RUNDIR/ping.bk"
sleep 0.5
innns $T-sw ip link set b1 down
expect_eventually "r2 is out of all four (init)" 3 all "$S2" b init
sleep 1.5
innns $T-sw ip link set b1 up
expect_eventually "its link back: Backup in all four" 6 all "$S2" b backup
loss "pings lost meanwhile" "$RUNDIR/ping.bk" 0 1
all "$S1" a active && [ "$(became "$S1" $A0 10)" = "$C1" ] && pass "r1 stayed Active throughout" || fail "r1 moved: $(rc "$S1" show vrrp 2>&1 | head -6)"

section "the following virtual router is deleted by commit on the Active Router"
refused "the tracked uplink's virtual router still cannot go" "follow $A0 vrrp 10" delete interfaces $A0 vrrp 10
C1=$(became "$S1" $A0 10)
apply "$S1" "deleted on r1" delete interfaces $A1 vrrp 20
expect_eventually "r1 has no route to the inside LAN" 3 no_subnet "$S1"
innns $T-h ip neigh flush dev eth0
expect_noping "the gateway stops answering" $T-h $VIP4
expect_noping6 "IPv6 too" $T-h $VIP6
up "$S1" a active && [ "$(became "$S1" $A0 10)" = "$C1" ] && inside "$S2" b backup && pass "the uplink's virtual router did not move, and r2's follower is still Backup" ||
	fail "after the delete: $(rc "$S1" show vrrp 2>&1 | head -4) / $(rc "$S2" show vrrp 2>&1 | head -6)"
! rc "$S1" show vrrp 2>/dev/null | grep -qE "^$A1 +20 " && pass "show vrrp on r1 no longer lists it" || fail "show vrrp still lists $A1"
apply "$S1" "and now the one it followed can be deleted" delete interfaces $A0 vrrp 10
wait_for 6 all "$S2" b active
all "$S2" b active && has_subnet "$S2" && pass "r2 takes both LANs" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
innns $T-h ip neigh flush dev eth0
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6

section "no advertisement was ever sent on the inside LAN"
stopcap $CAPL0 $CAPL1
n0=$(tcpdump -n -r "$RUNDIR/lan0-adverts.pcap" 2>/dev/null | wc -l)
n1=$(tcpdump -n -r "$RUNDIR/lan1-adverts.pcap" 2>/dev/null | wc -l)
[ "$n0" -ge 40 ] && pass "the uplink carried $n0 advertisements" || fail "the uplink carried $n0 advertisements: the capture does not see them"
[ "$n1" = 0 ] && pass "the inside LAN carried none" || fail "the inside LAN carried $n1 advertisements"
grep -l "command not found" "$RUNDIR"/*.log 2>/dev/null | head -1 | grep -q . && fail "a command of the lab was not found" || pass "every command of the lab ran"

finish
