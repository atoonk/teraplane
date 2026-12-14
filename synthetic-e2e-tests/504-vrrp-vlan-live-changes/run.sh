#!/usr/bin/env bash
# 504 - VRRP on a VLAN, through a link failure and through live commits.
#
#        host eth0.100  192.0.2.10, 2001:db8:1::10
#          |            default gateway 192.0.2.1 and 2001:db8:1::1
#     ------------ LAN, a trunk: the virtual router is on VLAN 100
#       |        |
#     r1 .2    r2 .3       vlan 100 { vrrp 10 { ... } }, r1 at priority 200
#
# The host pings the virtual address every 20 ms through every step, so each
# step has a number: how much a host loses.
#
# What it holds Teraplane to:
#   - on a VLAN the advertisements, the gratuitous ARP and the neighbor
#     advertisements carry the tag, and the virtual router is named after the
#     VLAN interface;
#   - the Active Router's link fails: it leaves the virtual router (Init), the
#     Backup takes over when its Active Down Interval runs out, and when the
#     link returns the router is Backup first and preempts after its own
#     interval, losing next to nothing;
#   - `preempt off`, `priority` and `advertise-interval` change by commit with
#     no port restart, and the virtual router is not restarted either: it
#     keeps its state and its counters. With `preempt off` a returning router
#     stays Backup under a lower priority; `preempt on` again and it takes
#     over. A higher priority on the Backup makes it the Active Router;
#   - at `advertise-interval 0.25` a dead Active Router is replaced in under
#     a second, the Backup having learned the interval from the
#     advertisements;
#   - a virtual address is replaced by commit: the new one answers, the old
#     one does not, and the IPv6 virtual router of the same group is not
#     disturbed;
#   - a second group is added to the VLAN by commit and removed again, and
#     the first one is not disturbed;
#   - a commit that restarts the ports (a new interface) is a planned
#     handover: the Active Router says goodbye first, the Backup takes over
#     after its skew time, and the router preempts when its ports are back.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e504
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
I1=${T}a0.100 I2=${T}b0.100
# a capture on the trunk: libpcap needs to be told about the tag
VF="vlan 100 and (vrrp or (ip6 proto 112) or arp or icmp6)"

section "Topology"
vrswitch $T-sw lan0
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}b0 $T-sw b0 lan0
# the host, on VLAN 100 of its link
nsadd $T-h
ip -n $T-sw link add h0 type veth peer name eth0 netns $T-h
ip -n $T-sw link set h0 master lan0
ip -n $T-sw link set h0 up
innns $T-h ethtool -K eth0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
innns $T-sw ethtool -K h0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
innns $T-h sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
ip -n $T-h link set eth0 up
ip -n $T-h link add link eth0 name eth0.100 type vlan id 100
ip -n $T-h link set eth0.100 up
ip -n $T-h addr add 192.0.2.10/24 dev eth0.100
ip -n $T-h route add default via $VIP4
ip -n $T-h -6 addr add 2001:db8:1::10/64 dev eth0.100 nodad
ip -n $T-h -6 route add default via $VIP6
# a spare link for the commit that adds an interface
nsadd $T-x
vlink ${T}x0 $T-x eth0
ip -n $T-x addr add 203.0.113.10/24 dev eth0
sysctl -qw "net.ipv6.conf.${T}x0.disable_ipv6=1"

# conf <file> <name> <port letter> <host part> <group 10 settings> [more in the VLAN] [more interfaces] [virtual IPv4 address]
conf() {
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 {
        driver afpacket;
        vlan 100 {
            address 192.0.2.$4/24;
            address 2001:db8:1::$4/64;
            vrrp 10 { address ${8:-$VIP4}; address $VIP6; $5 }
            ${6:-}
        }
    }
    ${7:-}
}
routing {
    table main {
    }
}
CONF
}
# load <socket> <file> : load and commit; the plan is left in $RUNDIR/plan.out
load() {
	rc "$1" config load "$2" >"$RUNDIR/plan.out" 2>&1 || { fail "config load $2: $(head -3 "$RUNDIR/plan.out")"; return 1; }
	rc "$1" commit >"$RUNDIR/commit.out" 2>&1 || { fail "commit of $2: $(head -3 "$RUNDIR/commit.out")"; return 1; }
}
live() { grep -q "port restart" "$RUNDIR/plan.out" && fail "$1: the plan names a port restart" || pass "$1: applied with no port restart"; }
# both <socket> <interface> <state> : the IPv4 and the IPv6 virtual router of VRID 10
both() { vr_is "$1" "$2" 10 ipv4 state "$3" && vr_is "$1" "$2" 10 ipv6 state "$3"; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
F1() { vr_field "$S1" $I1 10 "$@"; }
F2() { vr_field "$S2" $I2 10 "$@"; }
# watch <seconds> <name> : ping the virtual addresses every 20 ms for that long
# loss <what> <low> <high> : how many of those pings went unanswered
P4=$VIP4   # the virtual IPv4 address of the moment
watch() { pingloss $T-h $P4 "$1" "$RUNDIR/ping.$2"; pingloss $T-h $VIP6 "$1" "$RUNDIR/ping6.$2"; W=$2; }
loss() {
	lost_pings "$RUNDIR/ping.$W"; between "$1, pings to $P4 lost of one every 20 ms" "$LOST" "$2" "$3"
	lost_pings "$RUNDIR/ping6.$W"; between "  and to $VIP6" "$LOST" "$2" "$3"
}

section "a virtual router on VLAN 100"
conf "$RUNDIR/r1.conf" r1 a 2 "priority 200;"
conf "$RUNDIR/r2.conf" r2 b 3 ""
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0.pcap"; CAP=$_CAP_PID
# A commit saves the configuration to the file the daemon started from, so
# each daemon starts from a copy and the files here stay what they say.
cp "$RUNDIR/r1.conf" "$RUNDIR/r1.boot.conf"; cp "$RUNDIR/r2.conf" "$RUNDIR/r2.boot.conf"
start_teraplane "$RUNDIR/r1.boot.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.boot.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
expect_eventually "r1 is the Active Router on $I1, IPv4 and IPv6" 10 both "$S1" $I1 active
sleep 2.5
both "$S2" $I2 backup && pass "r2 is Backup on $I2" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -5)"
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/a0.pcap" >"$RUNDIR/a0.txt"
LL1=$(F1 ipv6 source)
n=$(grep -cE " advert $VMAC4 > 01:00:5e:00:00:12 vlan=100 192.0.2.2 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 csum=message len=[0-9]+$" "$RUNDIR/a0.txt")
[ "$n" -ge 2 ] && pass "IPv4 advertisements carry the tag: vlan=100 ($n seen)" || { fail "$n tagged IPv4 advertisements in the expected form"; grep " advert " "$RUNDIR/a0.txt" | head -3; }
n=$(grep -cE " advert $VMAC6 > 33:33:00:00:00:12 vlan=100 $LL1 > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VLL6,$VIP6 csum=pseudo len=[0-9]+$" "$RUNDIR/a0.txt")
[ "$n" -ge 2 ] && pass "and the IPv6 ones ($n seen)" || { fail "$n tagged IPv6 advertisements in the expected form"; grep " advert .*ff02::12" "$RUNDIR/a0.txt" | head -3; }
info "frame length on the trunk: $(grep -m1 " advert $VMAC4 " "$RUNDIR/a0.txt" | sed 's/.* len=/IPv4 /'), $(grep -m1 " advert $VMAC6 " "$RUNDIR/a0.txt" | sed 's/.* len=/IPv6 /') bytes"
n=$(grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=100 op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/a0.txt")
[ "$n" = 1 ] && pass "one gratuitous ARP, tagged" || fail "$n tagged gratuitous ARPs, want 1"
n=$(grep -cE " na $VMAC6 > 33:33:00:00:00:01 vlan=100 .* flags=R-O tlla=$VMAC6$" "$RUNDIR/a0.txt")
[ "$n" = 2 ] && pass "two unsolicited neighbor advertisements, tagged (the link-local and the global address)" || fail "$n tagged neighbor advertisements, want 2"
n=$(grep -c " vlan=- " "$RUNDIR/a0.txt")
[ "$n" = 0 ] && pass "nothing for the virtual router left untagged" || fail "$n untagged frames"
expect_ping "host -> $VIP4" $T-h $VIP4
expect_ping6 "host -> $VIP6" $T-h $VIP6
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"

section "the Active Router's link fails, and returns"
watch 5 down
sleep 1
T0=$(date +%s%N)
ip -n $T-sw link set a0 down
wait_for 8 both "$S2" $I2 active
between "r2 is Active, milliseconds after the link went down (3.61 s after the last advertisement)" "$(ms_since "$T0")" 2500 4200
loss "over the failure" 120 215
expect_eventually "r1 has left the virtual router: Init, link down" 3 both "$S1" $I1 init
[ "$(F1 ipv4 linkUp)" = false ] && pass "show vrrp on r1 says the link is down" || fail "r1 linkUp is [$(F1 ipv4 linkUp)]"
expect_show "in words: init (link down)" "$S1" "$I1 +10 +ipv4 +init \(link down\)" -- show vrrp
watch 7 up
sleep 0.5
T0=$(date +%s%N)
ip -n $T-sw link set a0 up
wait_for 3 both "$S1" $I1 backup && pass "the link is back: r1 is Backup first" || fail "r1 after the link came back: [$(F1 ipv4 state)]"
both "$S2" $I2 active && pass "  and r2 is still Active" || fail "r2 gave way before r1 asked"
wait_for 8 both "$S1" $I1 active
between "r1 is Active again, milliseconds after the link came back (3.22 s is its Active Down Interval)" "$(ms_since "$T0")" 3200 5500
expect_eventually "r2 is Backup again" 3 both "$S2" $I2 backup
loss "over the return" 0 10
[ "$(F1 ipv4 counters.becameActive)" = 2 ] && pass "r1 has become Active twice" || fail "r1 became Active [$(F1 ipv4 counters.becameActive)] times, want 2"

section "preempt off, by commit: the router that returns stays Backup"
conf "$RUNDIR/r1.nopreempt.conf" r1 a 2 "priority 200; preempt off;"
TX0=$(F1 ipv4 counters.advertsTx)
load "$S1" "$RUNDIR/r1.nopreempt.conf"; live "preempt off"
[ "$(F1 ipv4 preempt)" = false ] && pass "show vrrp: preempt is off" || fail "preempt is [$(F1 ipv4 preempt)]"
both "$S1" $I1 active && [ "$(F1 ipv4 counters.becameActive)" = 2 ] && [ "$(F1 ipv4 counters.advertsTx)" -ge "$TX0" ] &&
	pass "the virtual router was not restarted: still Active, its counters went on" || fail "the commit disturbed the virtual router: [$(F1 ipv4 state)] becameActive [$(F1 ipv4 counters.becameActive)] advertsTx $TX0 then [$(F1 ipv4 counters.advertsTx)]"
ip -n $T-sw link set a0 down
expect_eventually "link down again: r2 takes over" 8 both "$S2" $I2 active
ip -n $T-sw link set a0 up
wait_for 3 both "$S1" $I1 backup
sleep 6   # nearly twice its Active Down Interval
both "$S1" $I1 backup && both "$S2" $I2 active && pass "6 s after the link came back r1 (priority 200) is still Backup under r2 (priority 100)" ||
	fail "r1 [$(F1 ipv4 state)/$(F1 ipv6 state)], r2 [$(F2 ipv4 state)/$(F2 ipv6 state)]"
[ "$(F1 ipv4 active.address)/$(F1 ipv4 active.priority)" = "192.0.2.3/100" ] && pass "r1 names 192.0.2.3 at priority 100 as the Active Router" || fail "r1's Active Router: [$(F1 ipv4 active.address)/$(F1 ipv4 active.priority)]"
watch 6 preempt
sleep 0.5
T0=$(date +%s%N)
load "$S1" "$RUNDIR/r1.conf"; live "preempt on"
wait_for 8 both "$S1" $I1 active
between "preempt on again: r1 is Active, milliseconds after the commit" "$(ms_since "$T0")" 2000 4500
loss "over the preemption" 0 10

section "priority, by commit: the Backup is given the higher one"
conf "$RUNDIR/r2.250.conf" r2 b 3 "priority 250;"
capture $T-sw b0 "-Q in $VF" "$RUNDIR/b0.pcap"; CAP=$_CAP_PID
watch 6 prio
sleep 0.5
T0=$(date +%s%N)
load "$S2" "$RUNDIR/r2.250.conf"; live "priority 250 on r2"
wait_for 8 both "$S2" $I2 active
between "r2 is Active, milliseconds after the commit (its Active Down Interval is now 3.02 s)" "$(ms_since "$T0")" 2000 4500
expect_eventually "r1 is Backup" 3 both "$S1" $I1 backup
loss "over the change" 0 10
[ "$(F1 ipv4 active.priority)" = 250 ] && pass "r1 names an Active Router at priority 250" || fail "r1 sees priority [$(F1 ipv4 active.priority)]"
sleep 1.2
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
n=$(vdump "$RUNDIR/b0.pcap" | grep -c " advert $VMAC4 > .* vlan=100 192.0.2.3 > .* prio=250 ")
[ "$n" -ge 1 ] && pass "r2's advertisements say priority 250" || fail "no advertisement from r2 at priority 250"
watch 6 prio2
sleep 0.5
load "$S2" "$RUNDIR/r2.conf"; live "the default priority on r2 again"
expect_eventually "r1 (priority 200) takes the virtual router back" 8 both "$S1" $I1 active
expect_eventually "r2 is Backup" 3 both "$S2" $I2 backup
loss "over the change back" 0 10

section "advertise-interval 0.25, by commit: a dead router is replaced in under a second"
conf "$RUNDIR/r1.fast.conf" r1 a 2 "priority 200; advertise-interval 0.25;"
BA=$(F1 ipv4 counters.becameActive)
capture $T-sw a0 "-Q in $VF" "$RUNDIR/fast.pcap"; CAP=$_CAP_PID
load "$S1" "$RUNDIR/r1.fast.conf"; live "advertise-interval 0.25 on r1"
both "$S1" $I1 active && [ "$(F1 ipv4 counters.becameActive)" = "$BA" ] && pass "r1 is still Active and was not restarted" || fail "r1 [$(F1 ipv4 state)], becameActive $BA then [$(F1 ipv4 counters.becameActive)]"
sleep 2.5
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/fast.pcap" | grep " advert $VMAC4 " | tail -n +3 >"$RUNDIR/fast.txt"
n=$(grep -c " int=0.25 " "$RUNDIR/fast.txt"); nall=$(wc -l <"$RUNDIR/fast.txt")
[ "$n" -ge 6 ] && [ "$n" = "$nall" ] && pass "r1's advertisements say 0.25 s ($n seen)" || fail "$n of $nall advertisements say int=0.25"
gaps=$(awk 'NR > 1 { g = $1 - last; if (g < 0.2 || g > 0.3) bad++ } { last = $1 } END { print bad + 0 }' "$RUNDIR/fast.txt")
[ "$gaps" = 0 ] && pass "and come every 0.25 s: each gap between 0.2 and 0.3 s" || fail "$gaps gaps outside 0.2 to 0.3 s"
[ "$(F2 ipv4 active.advertiseInterval)" = 0.25 ] && pass "r2 has learned the Active Router's interval: 0.25 s" || fail "r2 has the Active Router's interval as [$(F2 ipv4 active.advertiseInterval)]"
[ "$(F2 ipv4 activeDownInterval)" = 0.90234375 ] && pass "its Active Down Interval is 3 x 0.25 + skew = 0.902 s" || fail "r2's Active Down Interval is [$(F2 ipv4 activeDownInterval)]"
[ "$(F2 ipv4 advertiseInterval)" = 1 ] && pass "its own configured interval is still 1 s" || fail "r2's own interval is [$(F2 ipv4 advertiseInterval)]"
watch 3 fast
sleep 1
T0=$(date +%s%N)
{ kill -KILL "$P1"; wait "$P1"; } 2>/dev/null
wait_for 5 both "$S2" $I2 active
between "r1 killed: r2 is Active, milliseconds after" "$(ms_since "$T0")" 600 1300
loss "over a hard failure at 0.25 s" 30 65
rm -f "$S1"
cp "$RUNDIR/r1.conf" "$RUNDIR/r1.boot.conf"
start_teraplane "$RUNDIR/r1.boot.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
expect_eventually "r1 is back with its first configuration, and Active" 10 both "$S1" $I1 active
expect_eventually "r2 is Backup" 3 both "$S2" $I2 backup

section "the virtual IPv4 address is replaced, by commit on both routers"
NEW4=192.0.2.254
conf "$RUNDIR/r1.new.conf" r1 a 2 "priority 200;" "" "" $NEW4
conf "$RUNDIR/r2.new.conf" r2 b 3 "" "" "" $NEW4
BA6=$(F1 ipv6 counters.becameActive)
capture $T-sw a0 "-Q in $VF" "$RUNDIR/new.pcap"; CAP=$_CAP_PID
load "$S1" "$RUNDIR/r1.new.conf"; live "the new address on r1"
load "$S2" "$RUNDIR/r2.new.conf"; live "the new address on r2"
new_active() { vr_is "$S1" $I1 10 ipv4 state active && [ "$(F1 ipv4 addresses)" = "['$NEW4']" ]; }
expect_eventually "r1 is the Active Router for $NEW4" 10 new_active
expect_eventually "r2 is Backup for it" 5 vr_is "$S2" $I2 10 ipv4 state backup
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/new.pcap" >"$RUNDIR/new.txt"
grep -q " advert $VMAC4 > .* prio=0 .* addrs=$VIP4 " "$RUNDIR/new.txt" && pass "r1 said goodbye for the old address (an advertisement at priority 0)" || fail "no priority 0 advertisement for the old address"
grep -qE " arp $VMAC4 > .* sender=$NEW4,$VMAC4 target=$NEW4,$VMAC4 gratuitous$" "$RUNDIR/new.txt" && pass "and announced the new one (a gratuitous ARP for $NEW4)" || fail "no gratuitous ARP for $NEW4"
innns $T-h ip neigh flush dev eth0.100
expect_ping "host -> $NEW4" $T-h $NEW4
expect_noping "host -> $VIP4: nobody has it now" $T-h $VIP4
[ "$(innns $T-h ip -4 neigh show $NEW4 | awk '{print $5}')" = $VMAC4 ] && pass "$NEW4 is at the same virtual MAC" || fail "the host has $NEW4 at [$(innns $T-h ip -4 neigh show $NEW4)]"
P4=$NEW4
[ "$(F1 ipv6 state)/$(F1 ipv6 counters.becameActive)" = "active/$BA6" ] && pass "the IPv6 virtual router of the same group was not disturbed" || fail "IPv6: [$(F1 ipv6 state)], becameActive $BA6 then [$(F1 ipv6 counters.becameActive)]"
expect_ping6 "host -> $VIP6" $T-h $VIP6

section "a second group on the same VLAN, added by commit and removed again"
G11="vrrp 11 { address 192.0.2.5; }"
conf "$RUNDIR/r1.two.conf" r1 a 2 "priority 200;" "vrrp 11 { address 192.0.2.5; priority 200; }" "" $NEW4
conf "$RUNDIR/r2.two.conf" r2 b 3 "" "$G11" "" $NEW4
BA=$(F1 ipv4 counters.becameActive)
load "$S1" "$RUNDIR/r1.two.conf"; live "vrrp 11 on r1"
load "$S2" "$RUNDIR/r2.two.conf"; live "vrrp 11 on r2"
expect_eventually "r1 is the Active Router of VRID 11" 10 vr_is "$S1" $I1 11 ipv4 state active
vr_is "$S2" $I2 11 ipv4 state backup && pass "r2 is its Backup" || fail "r2 VRID 11: [$(vr_field "$S2" $I2 11 ipv4 state)]"
expect_ping "host -> 192.0.2.5" $T-h 192.0.2.5
[ "$(innns $T-h ip -4 neigh show 192.0.2.5 | awk '{print $5}')" = 00:00:5e:00:01:0b ] && pass "at 00:00:5e:00:01:0b, the virtual MAC of VRID 11" || fail "the host has 192.0.2.5 at [$(innns $T-h ip -4 neigh show 192.0.2.5)]"
[ "$(F1 ipv4 state)/$(F1 ipv4 counters.becameActive)" = "active/$BA" ] && pass "VRID 10 was not disturbed" || fail "VRID 10: [$(F1 ipv4 state)], becameActive $BA then [$(F1 ipv4 counters.becameActive)]"
capture $T-sw a0 "-Q in $VF" "$RUNDIR/bye.pcap"; CAP=$_CAP_PID
load "$S1" "$RUNDIR/r1.new.conf"; live "vrrp 11 removed on r1"
expect_eventually "removed on r1: r2 takes VRID 11 over" 5 vr_is "$S2" $I2 11 ipv4 state active
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
n=$(vdump "$RUNDIR/bye.pcap" | grep -c " advert 00:00:5e:00:01:0b > .* vrid=11 prio=0 ")
[ "$n" = 1 ] && pass "r1 said goodbye for it: one advertisement at priority 0" || fail "$n priority 0 advertisements for VRID 11, want 1"
[ -z "$(vr_field "$S1" $I1 11 ipv4 state)" ] && pass "show vrrp on r1 no longer lists VRID 11" || fail "r1 still lists VRID 11"
expect_ping "host -> 192.0.2.5 through r2" $T-h 192.0.2.5
load "$S2" "$RUNDIR/r2.new.conf"; live "vrrp 11 removed on r2"
innns $T-h ip neigh flush dev eth0.100
expect_noping "removed on both: 192.0.2.5 is gone" $T-h 192.0.2.5
[ "$(F1 ipv4 state)/$(F1 ipv4 counters.becameActive)" = "active/$BA" ] && pass "VRID 10 was not disturbed by any of it" || fail "VRID 10: [$(F1 ipv4 state)], becameActive $BA then [$(F1 ipv4 counters.becameActive)]"
expect_ping "host -> $NEW4" $T-h $NEW4

section "a commit that restarts the ports: a planned handover"
conf "$RUNDIR/r1.port.conf" r1 a 2 "priority 200;" "" "${T}x0 { driver afpacket; address 203.0.113.1/24; }" $NEW4
capture $T-sw a0 "-Q in $VF" "$RUNDIR/port.pcap"; CAP=$_CAP_PID
watch 8 port
sleep 0.5
rc "$S1" config load "$RUNDIR/r1.port.conf" >"$RUNDIR/plan.out" 2>&1
grep -q "port restart" "$RUNDIR/plan.out" && pass "the plan says so: $(grep -m1 'port restart' "$RUNDIR/plan.out" | sed 's/  */ /g')" || { fail "the plan names no port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; }
T0=$(date +%s%N)
expect_ok "commit" rc "$S1" commit
wait_for 5 vr_is "$S2" $I2 10 ipv4 state active
between "r2 is Active, milliseconds after the commit began (its skew time is 609)" "$(ms_since "$T0")" 500 1500
wait_for 10 both "$S1" $I1 active
between "r1 is Active again, milliseconds after the commit began" "$(ms_since "$T0")" 3200 7000
expect_eventually "r2 is Backup again" 3 both "$S2" $I2 backup
loss "over the port restart" 20 50
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/port.pcap" >"$RUNDIR/port.txt"
n=$(grep -c " advert $VMAC4 > .* prio=0 " "$RUNDIR/port.txt")
[ "$n" = 1 ] && pass "r1 said goodbye before its ports went: one IPv4 advertisement at priority 0" || fail "$n IPv4 advertisements at priority 0, want 1"
n=$(grep -c " advert $VMAC6 > .* prio=0 " "$RUNDIR/port.txt")
[ "$n" = 1 ] && pass "and one for IPv6" || fail "$n IPv6 advertisements at priority 0, want 1"
kill -0 "$P1" 2>/dev/null && pass "the daemon was not restarted (pid $P1)" || fail "r1 exited"
expect_ping "the new interface works: 203.0.113.1 from its link" $T-x 203.0.113.1
expect_ping "host -> $NEW4" $T-h $NEW4
expect_ping6 "host -> $VIP6" $T-h $VIP6

finish
