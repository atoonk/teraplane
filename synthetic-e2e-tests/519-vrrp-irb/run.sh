#!/usr/bin/env bash
# 519 - VRRP on an IRB: two Teraplanes are the gateway of one bridged LAN.
#
#      ha .11                 h .10                  hb .12
#       |                      |                      |
#   [a2  r1 bridge  a0]----- switch -----[b0  r2 bridge  b2]
#        irb.1 .2 (200)                    irb.1 .3 (100)
#        VRID 10: 192.0.2.1, 2001:db8:1::1 on both
#       a1 |                                  | b1
#      ------------- uplink LAN (VRID 20, routed ports) -------------
#                              |
#                     server 198.51.100.10
#
# Each router bridges two ports, one to the shared switch and one to a host
# of its own, and routes for the LAN on its IRB. The virtual router is on the
# IRB unit.
#
# What it holds Teraplane to:
#   - advertisements heard through the bridge elect one Active Router, and
#     what it sends reaches every bridge port once, untagged, from the
#     virtual MAC;
#   - a host behind the Backup's own bridge reaches the gateway: the Backup
#     switches its frames to the Active Router and routes none of them. Its
#     MAC table has the virtual MAC on the port toward the Active Router;
#   - the Active Router has the virtual MAC on its IRB;
#   - the Active Router stops: the Backup takes over, its MAC table moves
#     the virtual MAC to its own IRB, and hosts keep their gateway;
#   - it returns and preempts: the MAC goes back to the port, with next to
#     nothing lost.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e519
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrport ${T}b0 $T-sw b0 lan0
vrport ${T}b1 $T-sw b1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 198.51.100.1 $SRV6/64 2001:db8:2::1
# a host on a bridge port of each router's own
ownhost() { # <ns> <router port> <host part>
	nsadd "$1"
	vlink "$2" "$1" eth0
	sysctl -qw "net.ipv6.conf.$2.disable_ipv6=1"; ip link set "$2" arp off
	ip netns exec "$1" ethtool -K eth0 tx off rx off >/dev/null 2>&1
	ip -n "$1" addr add 192.0.2.$3/24 dev eth0
	ip -n "$1" route add default via $VIP4
	ip -n "$1" -6 addr add 2001:db8:1::$3/64 dev eth0 nodad
	ip -n "$1" -6 route add default via $VIP6
}
ownhost $T-ha ${T}a2 11
ownhost $T-hb ${T}b2 12
conf() { # <file> <name> <port letter> <host part> <group settings>
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 { driver afpacket; bridge-domain bd1; }
    ${T}${3}2 { driver afpacket; bridge-domain bd1; }
    ${T}${3}1 {
        driver afpacket;
        address 198.51.100.$4/24;
        address 2001:db8:2::$4/64;
        vrrp 20 { address 198.51.100.1; address 2001:db8:2::1; $5 }
    }
    irb {
        unit 1 {
            address 192.0.2.$4/24;
            address 2001:db8:1::$4/64;
            vrrp 10 { address $VIP4; address $VIP6; $5 }
        }
    }
}
bridge-domains {
    bd1 { l3-interface irb.1; mac 02:00:00:05:19:0$4; }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/r1.conf" r1 a 2 "priority 200;"
conf "$RUNDIR/r2.conf" r2 b 3 ""
all() { # <socket> <port letter> <state>
	vr_is "$1" irb.1 10 ipv4 state "$3" && vr_is "$1" irb.1 10 ipv6 state "$3" &&
		vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"
}
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
# macport <socket> <mac> : the interface the bridge has that MAC on
macport() { rc "$1" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v m="$2" '$1 == m { print $2; exit }'; }

mac_both() { [ "$(macport "$1" $VMAC4)/$(macport "$1" $VMAC6)" = "$2/$2" ]; }
rd() { tcpdump -n -r "$1" "$2" 2>/dev/null | wc -l; }
# gw_is <ns> : the host has both virtual addresses at the virtual MACs
gw_is() {
	[ "$(innns "$1" ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] &&
		innns "$1" ip -6 neigh show $VIP6 | grep -q "lladdr $VMAC6"
}

section "election through the bridges: r1 Active, r2 Backup"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
expect_eventually "r1 is Active in all four virtual routers" 10 all "$S1" a active
capture $T-ha eth0 "$VF" "$RUNDIR/ha.pcap"; CA=$_CAP_PID
capture $T-h eth0 "$VF" "$RUNDIR/h.pcap"; CH=$_CAP_PID
capture $T-hb eth0 "$VF" "$RUNDIR/hb.pcap"; CB=$_CAP_PID
capture $T-sw b0 "-Q in $VF" "$RUNDIR/b0in.pcap"; CR=$_CAP_PID
sleep 5.5   # longer than r2's Active Down Interval, 3.61 s
innns $T-hb ping -c1 -W1 192.0.2.10 >/dev/null 2>&1   # hb's ARP leaves r2 on that port: the capture below is not an empty one
sleep 0.3
kill $CA $CH $CB $CR 2>/dev/null; wait $CA $CH $CB $CR 2>/dev/null
all "$S2" b backup && pass "r2 is Backup in all four after 5.5 s" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
[ "$(vr_field "$S2" irb.1 10 ipv4 active.address)/$(vr_field "$S2" irb.1 10 ipv4 active.priority)" = "192.0.2.2/200" ] &&
	pass "r2 names 192.0.2.2 at priority 200 as the Active Router of irb.1" || fail "r2's Active Router: [$(vr_field "$S2" irb.1 10 ipv4 active.address)/$(vr_field "$S2" irb.1 10 ipv4 active.priority)]"
[ "$(vr_field "$S2" irb.1 10 ipv4 counters.becameActive)$(vr_field "$S2" irb.1 10 ipv6 counters.becameActive)" = 00 ] && pass "r2 has never been Active on irb.1" || fail "r2 became Active on irb.1"
expect_show "show vrrp names the IRB unit" "$S1" "irb\.1 +10 +ipv4 +active .* this router +192\.0\.2\.1" -- show vrrp

section "the advertisements on the wire, on every bridge port"
LL1=$(vr_field "$S1" irb.1 10 ipv6 source)
want4="advert $VMAC4 > 01:00:5e:00:00:12 vlan=- 192.0.2.2 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 csum=message"
want6="advert $VMAC6 > 33:33:00:00:00:12 vlan=- $LL1 > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VLL6,$VIP6 csum=pseudo"
info "IPv4: $want4"
info "IPv6: $want6"
for who in "ha:r1's own port" "h:the switch" "hb:r2's bridge, two bridges away"; do
	f="$RUNDIR/${who%%:*}.pcap"; vdump "$f" | grep " advert " >"$f.txt"
	n4=$(grep -cF "$want4" "$f.txt"); n6=$(grep -cF "$want6" "$f.txt"); nall=$(wc -l <"$f.txt")
	between "host on ${who#*:}: IPv4 advertisements in 5.5 s" "$n4" 5 6
	between "  and IPv6" "$n6" 5 6
	[ "$nall" = $((n4 + n6)) ] && pass "  and none of any other form" || { fail "  $((nall - n4 - n6)) advertisements of another form"; grep -vF "$want4" "$f.txt" | grep -vF "$want6" | head -3; }
	for w in "IPv4:$want4" "IPv6:$want6"; do
		gaps=$(grep -F "${w#*:}" "$f.txt" | awk 'NR > 1 { g = $1 - last; if (g < 0.9 || g > 1.1) bad++ } { last = $1 } END { print bad + 0 }')
		[ "$gaps" = 0 ] && pass "  ${w%%:*}, one a second, each once: every gap between 0.9 and 1.1 s" || fail "  ${w%%:*}: $gaps gaps outside 0.9 to 1.1 s (a copy, or one missing)"
	done
done
grep -qF "$want4 len=60" "$RUNDIR/ha.pcap.txt" && pass "as r1 sends it, the IPv4 advertisement is 60 bytes" || fail "the IPv4 advertisement on r1's port: $(head -1 "$RUNDIR/ha.pcap.txt")"
n=$(vdump "$RUNDIR/b0in.pcap" | grep -cE " (advert|na) | gratuitous$"); c=$(vdump "$RUNDIR/b0in.pcap" | grep -c " arp ")
[ "$c" -ge 1 ] && pass "the capture of what leaves r2 holds hb's ARP request ($c)" || fail "the capture of what leaves r2 is empty: the next check says nothing"
[ "$n" = 0 ] && pass "nothing left r2 for the virtual router, and it sent no advertisement back into the LAN" ||
	{ fail "$n such frames left r2 while it was Backup"; vdump "$RUNDIR/b0in.pcap" | head -5; }

section "the virtual MAC in the MAC tables"
rc "$S2" show bridge-domains 2>/dev/null | sed 's/^/      /'
[ "$(macport "$S1" $VMAC4)/$(macport "$S1" $VMAC6)" = "irb.1/irb.1" ] && pass "the Active Router has both virtual MACs on its IRB" || fail "r1 has them on [$(macport "$S1" $VMAC4)/$(macport "$S1" $VMAC6)]"
[ "$(macport "$S2" $VMAC4)/$(macport "$S2" $VMAC6)" = "${T}b0/${T}b0" ] && pass "the Backup has learned both on its port toward the Active Router" || fail "r2 has them on [$(macport "$S2" $VMAC4)/$(macport "$S2" $VMAC6)]"

section "hosts on all three bridge ports use the virtual router"
capture $T-sw b1 "-Q in ip or ip6" "$RUNDIR/b1in.pcap"; CB=$_CAP_PID
capture $T-sw a1 "-Q in icmp or icmp6" "$RUNDIR/a1in.pcap"; CA=$_CAP_PID
D0=$(vr_drops "$S2")
case "$D0" in '' | *[!0-9]*) fail "r2's drop counter before the pings reads [$D0]"; D0=0 ;; esac
for h in ha h hb; do
	expect_ping "$h -> server through $VIP4" $T-$h $SRV4
	expect_ping6 "$h -> server through $VIP6" $T-$h $SRV6
	expect_ping "$h -> the virtual address itself" $T-$h $VIP4
	expect_ping6 "$h -> the IPv6 virtual address itself" $T-$h $VIP6
	gw_is $T-$h && pass "$h has its gateway at $VMAC4 and $VMAC6" || fail "$h: [$(innns $T-$h ip neigh show | grep -E "$VIP4|$VIP6 ")]"
done
innns $T-s ping -c1 -W1 198.51.100.3 >/dev/null 2>&1   # r2's own answer on its uplink: that capture is not an empty one
sleep 0.3
kill $CA $CB 2>/dev/null; wait $CA $CB 2>/dev/null
n=$(rd "$RUNDIR/a1in.pcap" "src host 192.0.2.12 or src host 2001:db8:1::12")
[ "$n" -ge 2 ] && pass "hb's packets left through r1's uplink ($n)" || fail "hb's packets on r1's uplink: $n"
n=$(rd "$RUNDIR/b1in.pcap" "net 192.0.2.0/24 or net 2001:db8:1::/64"); c=$(rd "$RUNDIR/b1in.pcap" "src host 198.51.100.3")
[ "$c" -ge 1 ] && pass "the capture of r2's uplink holds r2's own answer to the server ($c)" || fail "the capture of r2's uplink is empty: the next check says nothing"
[ "$n" = 0 ] && pass "r2, the Backup hb sits behind, routed none of the LAN's packets: it switched them to r1" || fail "r2 routed $n packets of the LAN while Backup"
n=$(($(vr_drops "$S2") - D0))
rc "$S2" show counters >/dev/null 2>&1 || fail "show counters failed on r2: the next check says nothing"
[ "$n" = 0 ] && pass "and dropped none: a frame for the virtual MAC is switched, not stopped" || fail "r2 dropped $n frames addressed to the virtual MAC"

section "the Active Router stops: the Backup takes over on its IRB"
capture $T-hb eth0 "$VF" "$RUNDIR/hb3.pcap"; CAP=$_CAP_PID
pingloss $T-h $SRV4 4 "$RUNDIR/ping.term"
pingloss $T-hb $SRV6 4 "$RUNDIR/ping6.term"
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all four, milliseconds after the signal (its skew time is 609)" "$(ms_since "$T0")" 600 1600
lost_pings "$RUNDIR/ping.term"
between "h: pings lost of one every 20 ms (0.61 s is 30)" "$LOST" 20 80
lost_pings "$RUNDIR/ping6.term"
between "hb, over IPv6" "$LOST" 20 80
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/hb3.pcap" >"$RUNDIR/hb3.txt"
n=$(grep -c " advert .* 192.0.2.2 > .* prio=0 " "$RUNDIR/hb3.txt")
[ "$n" = 1 ] && pass "r1 said so: one IPv4 advertisement at priority 0, seen two bridges away" || fail "$n IPv4 advertisements at priority 0, want 1"
n=$(grep -c " advert .* $LL1 > ff02::12 .* prio=0 " "$RUNDIR/hb3.txt")
[ "$n" = 1 ] && pass "and one over IPv6" || fail "$n IPv6 advertisements at priority 0, want 1"
grep -q " advert $VMAC4 > .* 192.0.2.3 > 224.0.0.18 .* prio=100 " "$RUNDIR/hb3.txt" && pass "r2 advertises from the same virtual MAC, out of its IRB" || fail "no advertisement from r2"
n=$(awk '/prio=0 /{z = 1} z && / arp .* gratuitous$/{n++} END { print n + 0 }' "$RUNDIR/hb3.txt")
[ "$n" = 1 ] && pass "and sent its gratuitous ARP for $VIP4, once" || fail "$n gratuitous ARPs after the takeover, want 1"
[ "$(macport "$S2" $VMAC4)/$(macport "$S2" $VMAC6)" = "irb.1/irb.1" ] && pass "r2's MAC table has both virtual MACs on its IRB now" || fail "r2 has them on [$(macport "$S2" $VMAC4)/$(macport "$S2" $VMAC6)]"
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
for h in h hb; do
	expect_ping "$h -> server through r2" $T-$h $SRV4
	expect_ping6 "$h -> server through r2, IPv6" $T-$h $SRV6
	gw_is $T-$h && pass "$h still has its gateway at the virtual MACs" || fail "$h: [$(innns $T-$h ip neigh show | grep -E "$VIP4|$VIP6 ")]"
done

section "r1 starts again and preempts: the virtual MAC goes back to the port"
pingloss $T-h $SRV4 7 "$RUNDIR/ping.back"
pingloss $T-hb $SRV6 7 "$RUNDIR/ping6.back"
rm -f "$S1"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
all "$S1" a backup && pass "r1 starts as Backup" || fail "r1 at start: $(rc "$S1" show vrrp 2>&1 | head -6)"
rc "$S1" show bridge-domains >/dev/null 2>&1 || fail "show bridge-domains failed on r1: the next check says nothing"
[ -z "$(macport "$S1" $VMAC4)" ] || [ "$(macport "$S1" $VMAC4)" = ${T}a0 ] && pass "and has the virtual MAC on its port toward r2, or not yet" || fail "r1, Backup, has the virtual MAC on [$(macport "$S1" $VMAC4)]"
wait_for 10 all "$S1" a active
expect_eventually "r1 is Active again" 1 all "$S1" a active
expect_eventually "r2 is Backup again" 3 all "$S2" b backup
lost_pings "$RUNDIR/ping.back"
between "h: pings lost over the restart and the preemption" "$LOST" 0 10
lost_pings "$RUNDIR/ping6.back"
between "hb, over IPv6" "$LOST" 0 10
expect_eventually "r2 has both virtual MACs on its port toward r1 again" 3 mac_both "$S2" ${T}b0
[ "$(macport "$S1" $VMAC4)/$(macport "$S1" $VMAC6)" = "irb.1/irb.1" ] && pass "and r1 has them on its IRB" || fail "r1 has them on [$(macport "$S1" $VMAC4)/$(macport "$S1" $VMAC6)]"
for h in ha h hb; do expect_ping "$h -> server" $T-$h $SRV4; expect_ping6 "$h -> server, IPv6" $T-$h $SRV6; done
[ "$(vr_field "$S2" irb.1 10 ipv4 counters.becameActive)" = 1 ] && pass "r2 became Active once in all this" || fail "r2 became Active $(vr_field "$S2" irb.1 10 ipv4 counters.becameActive) times"

section "live commits: the virtual router leaves the IRB and returns"
sed 's/vrrp 10 {[^}]*}//' "$RUNDIR/r1.conf" >"$RUNDIR/r1-none.conf"
cp "$RUNDIR/r1.conf" "$RUNDIR/r1-again.conf"
grep -q "vrrp 10" "$RUNDIR/r1-none.conf" && fail "the lab's edit left vrrp 10 in place"
expect_ok "r1 loads the configuration without vrrp 10" rc "$S1" config load "$RUNDIR/r1-none.conf"
expect_ok "commit on r1, the Active Router: no vrrp on irb.1" rc "$S1" commit
rc "$S1" show vrrp >/dev/null 2>&1 || fail "show vrrp failed on r1: the next check says nothing"
[ -z "$(vr_field "$S1" irb.1 10 ipv4 state)" ] && pass "r1 has no virtual router on irb.1" || fail "r1 still has one: $(vr_field "$S1" irb.1 10 ipv4 state)"
wait_for 6 vr_is "$S2" irb.1 10 ipv4 state active && vr_is "$S2" irb.1 10 ipv6 state active && pass "r2 took over irb.1" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
expect_eventually "r1's bridge has let go of the virtual MACs and learned them on its port toward r2" 4 mac_both "$S1" ${T}a0
for h in ha h hb; do expect_ping "$h -> server through r2" $T-$h $SRV4; expect_ping6 "$h -> server through r2, IPv6" $T-$h $SRV6; done
expect_ok "r1 loads the configuration with vrrp 10" rc "$S1" config load "$RUNDIR/r1-again.conf"
expect_ok "commit on r1: vrrp 10 on irb.1 again" rc "$S1" commit
expect_eventually "r1 is Active on irb.1 again" 8 vr_is "$S1" irb.1 10 ipv4 state active
expect_eventually "with both virtual MACs on its IRB" 3 mac_both "$S1" irb.1
expect_eventually "r2 is Backup again, in both families and on its uplink: a standby, by its own state" 6 all "$S2" b backup
expect_eventually "with the virtual MACs on its port toward r1" 4 mac_both "$S2" ${T}b0
for h in ha h hb; do expect_ping "$h -> server through r1" $T-$h $SRV4; expect_ping6 "$h -> server through r1, IPv6" $T-$h $SRV6; done

for s in "$S1" "$S2"; do
	c=$(rc "$s" show counters 2>/dev/null) || { fail "show counters failed on $s"; continue; }
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
done
finish
