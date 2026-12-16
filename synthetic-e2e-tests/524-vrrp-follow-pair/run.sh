#!/usr/bin/env bash
# 524 - A LAN whose gateway follows the virtual router of another interface.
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
# Neither router has an address of its own on the inside LAN. The gateway
# address there, with its subnet, is on whichever router is the Active Router
# of the uplink's virtual router.
#
# What it holds Teraplane to:
#   - the following virtual router is Backup while the one it follows is, and
#     Active in the same step; it then sends one gratuitous ARP and one
#     neighbor advertisement per address from its own virtual MAC;
#   - no VRRP advertisement is ever sent on the inside LAN, by either router,
#     through every failover of the lab (the uplink has them: the lab can fail);
#   - the subnet is a connected route of the Active Router only: the Backup has
#     no route to it and no address in it;
#   - the Active Router asks for the host from the virtual address and the
#     virtual MAC, IPv4 and IPv6, so the host never learns a router's own MAC;
#   - hosts reach the uplink through the virtual addresses and can ping them;
#   - a Backup handed frames directly answers nothing for the gateway and
#     forwards nothing sent to its virtual MAC;
#   - the Active Router stops: the inside LAN moves with the uplink, in the
#     Backup's skew time, IPv4 and IPv6; it starts again and preempts with
#     almost nothing lost;
#   - the uplink of the Active Router loses its link: both virtual routers
#     leave it, the other router takes both LANs; and back;
#   - the limit, stated in the documentation and held here: the inside link of
#     the Active Router fails and nothing moves, since the inside LAN is not
#     watched. `track` on the uplink's virtual router is the answer (lab 528).
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e524
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=198.51.100.1 VIP6=2001:db8:2::1 VLL6=fe80::200:5eff:fe00:214
VMAC4=00:00:5e:00:01:14 VMAC6=00:00:5e:00:02:14
H4=198.51.100.10 H6=2001:db8:2::10
SRV4=192.0.2.10 SRV6=2001:db8:1::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrport ${T}b0 $T-sw b0 lan0
vrport ${T}b1 $T-sw b1 lan1
vrhost $T-s $T-sw s0 lan0 $SRV4/24 192.0.2.1 $SRV6/64 2001:db8:1::1
vrhost $T-h $T-sw h0 lan1 $H4/24 $VIP4 $H6/64 $VIP6
HMAC=$(innns $T-h cat /sys/class/net/eth0/address)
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
        vrrp 20 { address $VIP4/24; address $VIP6/64; follow ${T}${3}0 vrrp 10; }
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
# all <socket> <port letter> <state> : all four virtual routers of a router
all() {
	vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3" &&
		vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"
}
# inside <socket> <port letter> <state> : the two that follow
inside() { vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
# routes <socket> : the routing table without colours
routes() { rc "$1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# has_subnet <socket> : both subnets of the inside LAN are connected routes
has_subnet() { local r; r=$(routes "$1"); grep -qE "^198\.51\.100\.0/24 +connected .* ${T}[ab]1 +active" <<<"$r" && grep -qE "^2001:db8:2::/64 +connected .* ${T}[ab]1 +active" <<<"$r"; }
no_subnet() { local r; r=$(routes "$1"); ! grep -qE "198\.51\.100\.|2001:db8:2::" <<<"$r"; }

# Every VRRP advertisement the inside LAN carries during the lab, and the
# uplink's as the proof that the filter sees them.
capture $T-sw lan1 "vrrp or (ip6 proto 112)" "$RUNDIR/lan1-adverts.pcap"; CAPL1=$_CAP_PID
capture $T-sw lan0 "vrrp or (ip6 proto 112)" "$RUNDIR/lan0-adverts.pcap"; CAPL0=$_CAP_PID

section "one router alone: the follower is Backup with its leader, and Active in the same step"
capture $T-h eth0 "$VF" "$RUNDIR/h1.pcap"; CAP=$_CAP_PID
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
all "$S1" a backup && pass "r1 starts as Backup in all four virtual routers" || fail "r1 at start: $(rc "$S1" show vrrp 2>&1 | head -6)"
[ "$(vr_field "$S1" ${T}a1 20 ipv4 follows)" = "${T}a0 vrrp 10" ] && pass "the inside one says what it follows" || fail "follows: [$(vr_field "$S1" ${T}a1 20 ipv4 follows)]"
no_subnet "$S1" && pass "a Backup has no route to the inside LAN" || { fail "a Backup has routes to the inside LAN"; routes "$S1" | sed 's/^/      /'; }
if innns $T-h ping -c1 -W0.5 $VIP4 >/dev/null 2>&1; then fail "the gateway answered while its only router was Backup"
else pass "the gateway does not answer while its only router is Backup"; fi
innns $T-h ip neigh flush dev eth0
wait_for 10 all "$S1" a active
between "r1 is Active in all four, milliseconds after its start" "$(ms_since "$T0")" 3200 5500
has_subnet "$S1" && pass "the inside subnets are connected routes of the Active Router" || { fail "no connected route to the inside LAN"; routes "$S1" | sed 's/^/      /'; }
expect_show "show vrrp names the leader in place of an Active Router" "$S1" "${T}a1 +20 +ipv4 +active .* follows ${T}a0 vrrp 10 +198\.51\.100\.1" -- show vrrp
expect_show "and the subnet the address brings" "$S1" "${T}a1 vrrp 20 ipv4: 198\.51\.100\.0/24 connected to ${T}a1 while this router is active" -- show vrrp
sleep 0.3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/h1.pcap" >"$RUNDIR/h1.txt"
info "what the host saw from the virtual MACs:"; grep -E " ($VMAC4|$VMAC6) > " "$RUNDIR/h1.txt" | sed 's/^/      /'
n=$(grep -cE "^[0-9.]+ arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/h1.txt")
[ "$n" -ge 1 ] && pass "a gratuitous ARP for $VIP4, from and naming the virtual MAC of VRID 20 ($n)" || fail "no gratuitous ARP for $VIP4 in the expected form"
bad=$(grep -E " arp $VMAC4 > ff:ff:ff:ff:ff:ff .* gratuitous$" "$RUNDIR/h1.txt" | grep -cvE "^[0-9.]+ arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$")
[ "$bad" = 0 ] && pass "and no gratuitous ARP from that MAC in any other form" || fail "$bad gratuitous ARPs from $VMAC4 in another form"
for a in $VLL6 $VIP6; do
	n=$(grep -cE "^[0-9.]+ na $VMAC6 > 33:33:00:00:00:01 vlan=- $a > ff02::1 hlim=255 target=$a flags=R-O tlla=$VMAC6$" "$RUNDIR/h1.txt")
	[ "$n" -ge 1 ] && pass "an unsolicited neighbor advertisement for $a (router, override, the virtual MAC; $n)" || fail "no neighbor advertisement for $a in the expected form"
done
n=$(grep -c " advert " "$RUNDIR/h1.txt")
[ "$n" = 0 ] && pass "and no advertisement" || fail "$n advertisements on the inside LAN"
[ "$(vr_field "$S1" ${T}a1 20 ipv4 counters.becameActive)" = 1 ] && pass "the follower counts one takeover" || fail "the follower became Active [$(vr_field "$S1" ${T}a1 20 ipv4 counters.becameActive)] times"

section "the switch keeps the virtual MAC: the follower announces again every second"
# It sends no advertisement and forwards from the port's own MAC, so this is
# all a switch ever hears from the virtual MAC of an idle gateway.
capture $T-h eth0 "$VF" "$RUNDIR/h1r.pcap"; CAP=$_CAP_PID
sleep 4.3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/h1r.pcap" >"$RUNDIR/h1r.txt"
between "gratuitous ARPs from the virtual MAC in 4.3 s" "$(grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff .* sender=$VIP4,$VMAC4 .* gratuitous$" "$RUNDIR/h1r.txt")" 3 6
between "and neighbor advertisements for $VIP6" "$(grep -cE " na $VMAC6 > 33:33:00:00:00:01 .* target=$VIP6 flags=R-O tlla=$VMAC6$" "$RUNDIR/h1r.txt")" 3 6
fdb() { bridge -n $T-sw fdb show br lan1 | grep -iE "^($1) dev a1 "; }
fdb "$VMAC4" >/dev/null && fdb "$VMAC6" >/dev/null && pass "the switch has both virtual MACs on r1's port" || { fail "the switch's MAC table lacks a virtual MAC on r1's port"; bridge -n $T-sw fdb show br lan1 | grep -i 00:00:5e | sed 's/^/      /'; }
# The switch forgets (its table aged out, or the takeover's announcement was lost).
bridge -n $T-sw fdb del $VMAC4 dev a1 master; bridge -n $T-sw fdb del $VMAC6 dev a1 master
expect_eventually "forgotten by the switch, both are learned again within two seconds" 2 bash -c "bridge -n $T-sw fdb show br lan1 | grep -qiE '^$VMAC4 dev a1 ' && bridge -n $T-sw fdb show br lan1 | grep -qiE '^$VMAC6 dev a1 '"

section "hosts use the gateway; the router asks for them from the virtual address"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/h2.pcap"; CAP=$_CAP_PID
expect_ping "host -> server through $VIP4" $T-h $SRV4
expect_ping6 "host -> server through $VIP6" $T-h $SRV6
expect_ping "host -> the gateway address itself" $T-h $VIP4
expect_ping6 "host -> the IPv6 gateway address itself" $T-h $VIP6
expect_ping "server -> host" $T-s $H4
expect_ping6 "server -> host, IPv6" $T-s $H6
# The router has to ask for a host itself: a second address the host has
# never spoken from, so the router cannot have learned it.
innns $T-h ip addr add 198.51.100.11/24 dev eth0
innns $T-h ip -6 addr add 2001:db8:2::11/64 dev eth0 nodad
expect_ping "server -> an address the router must ask for" $T-s 198.51.100.11
expect_ping6 "server -> one it must solicit, IPv6" $T-s 2001:db8:2::11
sleep 0.3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
innns $T-h ip -6 neigh show $VIP6 | grep -q "lladdr $VMAC6 router" && pass "and at $VMAC6 for IPv6, marked as a router" || fail "the host has $VIP6 at [$(innns $T-h ip -6 neigh show $VIP6)]"
R1MAC=$(cat /sys/class/net/${T}a1/address)
rd() { tcpdump -n -e -r "$1" "$2" 2>/dev/null | wc -l; }
n=$(rd "$RUNDIR/h2.pcap" "arp[6:2] == 1 and ether src $VMAC4 and arp src host $VIP4 and arp dst host 198.51.100.11")
[ "$n" -ge 1 ] && pass "the router's ARP request for it comes from $VIP4 at $VMAC4 ($n)" ||
	{ fail "no ARP request from the virtual address and MAC"; tcpdump -n -e -r "$RUNDIR/h2.pcap" "arp[6:2] == 1 and not ether src $HMAC" 2>/dev/null | head -4; }
n=$(rd "$RUNDIR/h2.pcap" "icmp6 and ip6[40] == 135 and ether src $VMAC6 and (src host $VIP6 or src host $VLL6)")
[ "$n" -ge 1 ] && pass "its neighbor solicitation comes from a virtual address at $VMAC6 ($n)" ||
	{ fail "no neighbor solicitation from the virtual address and MAC"; tcpdump -n -e -r "$RUNDIR/h2.pcap" "icmp6 and ip6[40] == 135 and not ether src $HMAC" 2>/dev/null | head -4; }
n=$(rd "$RUNDIR/h2.pcap" "ether src $R1MAC and (arp or (icmp6 and (ip6[40] == 135 or ip6[40] == 136)))")
[ "$n" = 0 ] && pass "nothing on the inside LAN names r1's own MAC: no ARP, solicitation or advertisement from it" ||
	{ fail "$n ARP or neighbor discovery frames from r1's own MAC"; tcpdump -n -e -r "$RUNDIR/h2.pcap" "ether src $R1MAC" 2>/dev/null | head -4; }

section "a second router with a lower priority stays Backup, and is not on the inside LAN at all"
capture $T-sw b1 "-Q in $VF" "$RUNDIR/b1in.pcap"; CAPB=$_CAP_PID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
sleep 5.5
kill $CAPB 2>/dev/null; wait $CAPB 2>/dev/null
all "$S2" b backup && pass "r2 is Backup in all four after 5.5 s" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
all "$S1" a active && pass "r1 is still Active in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
no_subnet "$S2" && pass "r2 has no route to the inside LAN" || { fail "r2 has routes to the inside LAN"; routes "$S2" | sed 's/^/      /'; }
n=$(vdump "$RUNDIR/b1in.pcap" | grep -cE " (advert|na) | arp ")
[ "$n" = 0 ] && pass "nothing left r2 on the inside LAN: no advertisement, ARP or neighbor advertisement" ||
	{ fail "$n such frames left r2 on the inside LAN while it was Backup"; vdump "$RUNDIR/b1in.pcap" | head -5; }

section "a Backup keeps out of it (frames handed to r2 directly)"
capture $T-sw b1 "-Q in arp or icmp or icmp6" "$RUNDIR/b1e.pcap"; CAPB=$_CAP_PID
capture $T-s eth0 "udp and portrange 9524-9525" "$RUNDIR/s.pcap"; CAP=$_CAP_PID
D0=$(vr_drops "$S2")
innns $T-sw python3 - b1 "$HMAC" <<'PY'
import sys, time
from scapy.all import ARP, Ether, ICMP, IP, IPv6, UDP, ICMPv6EchoRequest, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, sendp
port, hmac = sys.argv[1:3]
h4, h6 = "198.51.100.10", "2001:db8:2::10"
vmac4, vmac6 = "00:00:5e:00:01:14", "00:00:5e:00:02:14"
frames = [
    Ether(src=hmac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=hmac, psrc=h4, pdst="198.51.100.1"),
    Ether(src=hmac, dst="33:33:ff:00:00:01") / IPv6(src=h6, dst="ff02::1:ff00:1", hlim=255) / ICMPv6ND_NS(tgt="2001:db8:2::1") / ICMPv6NDOptSrcLLAddr(lladdr=hmac),
    Ether(src=hmac, dst=vmac4) / IP(src=h4, dst="198.51.100.1") / ICMP(id=0x524, seq=1),
    Ether(src=hmac, dst=vmac6) / IPv6(src=h6, dst="2001:db8:2::1") / ICMPv6EchoRequest(id=0x524, seq=1),
    Ether(src=hmac, dst=vmac4) / IP(src=h4, dst="192.0.2.10") / UDP(sport=9524, dport=9524) / b"to the virtual MAC",
    Ether(src=hmac, dst=vmac6) / IPv6(src=h6, dst="2001:db8:1::10") / UDP(sport=9525, dport=9525) / b"to the virtual MAC",
]
for _ in range(3):
    sendp(frames, iface=port, verbose=False)
    time.sleep(0.3)
PY
sleep 0.5
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
none() { [ "$2" = 0 ] && pass "$1" || fail "$1 (saw $2)"; }
none "r2 answers nothing on the inside LAN: no ARP reply, neighbor advertisement or echo reply" "$(rd "$RUNDIR/b1e.pcap" "(arp[6:2] == 2) or (icmp[icmptype] == icmp-echoreply) or (icmp6 and (ip6[40] == 136 or ip6[40] == 129))")"
none "r2 forwards nothing sent to the virtual MAC" "$(rd "$RUNDIR/s.pcap" "udp")"
n=$(($(vr_drops "$S2") - D0))
[ "$n" = 12 ] && pass "r2 counts what it dropped: vrrp-not-active +12, so the frames did reach it" || fail "vrrp-not-active rose by $n, want 12"

section "the Active Router stops (SIGTERM): the inside LAN moves with the uplink"
expect_ping "host -> server before" $T-h $SRV4
capture $T-h eth0 "$VF" "$RUNDIR/h3.pcap"; CAP=$_CAP_PID
pingloss $T-h $SRV4 4 "$RUNDIR/ping.term"
pingloss $T-h $SRV6 4 "$RUNDIR/ping6.term"
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all four, milliseconds after the signal (its skew time is 609)" "$(ms_since "$T0")" 600 1600
has_subnet "$S2" && pass "r2 has the inside subnets as connected routes" || { fail "r2 has no connected route to the inside LAN"; routes "$S2" | sed 's/^/      /'; }
lost_pings "$RUNDIR/ping.term"
between "pings lost of one every 20 ms (0.61 s is 30)" "$LOST" 20 80
lost_pings "$RUNDIR/ping6.term"
between "and over IPv6" "$LOST" 20 80
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/h3.pcap" >"$RUNDIR/h3.txt"
n=$(grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff .* sender=$VIP4,$VMAC4 .* gratuitous$" "$RUNDIR/h3.txt")
[ "$n" -ge 1 ] && pass "r2 sent its gratuitous ARP for $VIP4 on the inside LAN ($n)" || fail "no gratuitous ARP after the takeover"
n=$(grep -cE " na $VMAC6 > .* target=$VIP6 " "$RUNDIR/h3.txt")
[ "$n" -ge 1 ] && pass "and its neighbor advertisement for $VIP6 ($n)" || fail "no neighbor advertisement for $VIP6 after the takeover"
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is still at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6
expect_ping "server -> host through r2" $T-s $H4

section "r1 starts again: Backup first, then it preempts on both LANs"
pingloss $T-h $SRV4 7 "$RUNDIR/ping.back"
pingloss $T-h $SRV6 7 "$RUNDIR/ping6.back"
rm -f "$S1"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
all "$S1" a backup && pass "r1 starts as Backup" || fail "r1 at start: $(rc "$S1" show vrrp 2>&1 | head -6)"
wait_for 10 all "$S1" a active
expect_eventually "r2 is Backup again in all four" 3 all "$S2" b backup
expect_eventually "and has no route to the inside LAN any more" 3 no_subnet "$S2"
lost_pings "$RUNDIR/ping.back"
between "pings lost over the restart and the preemption" "$LOST" 0 10
lost_pings "$RUNDIR/ping6.back"
between "and over IPv6" "$LOST" 0 10

section "the uplink of the Active Router loses its link: both LANs move"
pingloss $T-h $SRV4 8 "$RUNDIR/ping.up"
sleep 1
innns $T-sw ip link set a0 down
expect_eventually "r1 is out of all four (init)" 3 all "$S1" a init
expect_show "r1 says why: the one it follows has no link" "$S1" "${T}a0 +10 +ipv4 +init \(link down\)" -- show vrrp
expect_show "and the inside one, whose own link is up, is out with it" "$S1" "${T}a1 +20 +ipv4 +init +[0-9a-z.]+ +- +follows ${T}a0 vrrp 10" -- show vrrp
no_subnet "$S1" && pass "r1 has no route to the inside LAN" || { fail "r1 still has routes to the inside LAN"; routes "$S1" | sed 's/^/      /'; }
expect_eventually "r2 is Active in all four" 8 all "$S2" b active
lost_pings "$RUNDIR/ping.up"
between "pings lost of one every 20 ms (r2 waits out its Active Down Interval, 3.61 s)" "$LOST" 120 230
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6
innns $T-sw ip link set a0 up
wait_for 10 all "$S1" a active
expect_eventually "the link back: r1 preempts on both LANs, r2 is Backup" 3 all "$S2" b backup
expect_ping "host -> server through r1" $T-h $SRV4
expect_ping6 "host -> server through r1, IPv6" $T-h $SRV6

section "the limit: the inside link of the Active Router fails, and nothing moves"
innns $T-sw ip link set a1 down
expect_eventually "r1's inside virtual routers are out (init)" 3 inside "$S1" a init
expect_show "show vrrp says it is the link" "$S1" "${T}a1 +20 +ipv4 +init \(link down\)" -- show vrrp
sleep 4.5   # longer than r2's Active Down Interval
vr_is "$S1" ${T}a0 10 ipv4 state active && inside "$S2" b backup && pass "r1 is still Active on the uplink, so r2 stays Backup on both" || fail "the states moved: $(rc "$S2" show vrrp 2>&1 | head -6)"
expect_noping "the host has no gateway meanwhile" $T-h $SRV4
innns $T-sw ip link set a1 up
capture $T-h eth0 "$VF" "$RUNDIR/h5.pcap"; CAP=$_CAP_PID
expect_eventually "the link back: r1's inside virtual routers are Active at once" 3 inside "$S1" a active
expect_ping "host -> server" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
sleep 0.3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
n=$(vdump "$RUNDIR/h5.pcap" | grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff .* sender=$VIP4,$VMAC4 .* gratuitous$")
[ "$n" -ge 1 ] && pass "and it said so on the LAN: a gratuitous ARP from the virtual MAC ($n)" || fail "no gratuitous ARP when the inside link came back"

section "no advertisement was ever sent on the inside LAN"
kill $CAPL0 $CAPL1 2>/dev/null; wait $CAPL0 $CAPL1 2>/dev/null
n0=$(tcpdump -n -r "$RUNDIR/lan0-adverts.pcap" 2>/dev/null | wc -l)
n1=$(tcpdump -n -r "$RUNDIR/lan1-adverts.pcap" 2>/dev/null | wc -l)
[ "$n0" -ge 40 ] && pass "the uplink carried $n0 advertisements" || fail "the uplink carried $n0 advertisements: the capture does not see them"
[ "$n1" = 0 ] && pass "the inside LAN carried none" || fail "the inside LAN carried $n1 advertisements"
grep -l "command not found" "$RUNDIR"/*.log 2>/dev/null | head -1 | grep -q . && fail "a command of the lab was not found" || pass "every command of the lab ran"

finish
