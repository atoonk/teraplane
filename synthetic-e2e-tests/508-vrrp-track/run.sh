#!/usr/bin/env bash
# 508 - A virtual router follows the link of another interface (`track`).
#
#                 host 192.0.2.10, 2001:db8:1::10
#                   |   default gateway 192.0.2.1 and 2001:db8:1::1
#            ---------------- LAN (VRID 10)
#             |            |
#        r1 .2 (200)    r2 .3 (100)      priority in brackets
#             |            |
#            ---------------- uplink LAN (VRID 20, 198.51.100.1 and 2001:db8:2::1)
#                   |
#                 server 198.51.100.10, 2001:db8:2::10
#
# A router with two sides has two virtual routers, and VRRP runs each on its
# own. When one side of r1 loses its link, only that side's virtual router
# moves to r2: the other stays on r1, which can no longer forward what it is
# handed. Each virtual router here tracks the interface of the other side, so
# both move together.
#
# What it holds Teraplane to:
#   - `show vrrp` lists what each virtual router tracks, and the link of it;
#   - r1's LAN link fails: its uplink virtual router leaves too. It is told
#     on the wire (one advertisement at priority 0, IPv4 and IPv6, and then
#     silence), so r2 has the uplink after its skew time, 0.61 s, while the
#     LAN, which r1 can no longer reach, waits out the Active Down Interval.
#     Then traffic passes through r2 in both directions;
#   - `show vrrp` on r1 names the reason: init (link down) on the LAN and
#     init (<the LAN port> down) on the uplink;
#   - the link returns: r1 is Backup first in all four, then preempts in all
#     four, and almost nothing is lost;
#   - the other way round: r1's uplink fails, the hosts are told (priority 0
#     on the LAN), and they have their gateway back after the skew time;
#   - `track <interface> decrement <n>`, set by commit with no restart of the
#     virtual router: the priority drops instead (200 - 150 = 50, on the wire
#     and in `show vrrp`), r1 stays in the group as Backup, and r2 takes over
#     because 50 is below its 100;
#   - a decrement too small (200 - 50 = 150) moves nothing, and the hosts are
#     left with a gateway that has no uplink: the failure this feature is
#     for, and the proof that the lab can fail;
#   - `track` deleted by commit: the uplink's failure is nothing to the LAN's
#     virtual router any more;
#   - what cannot work is refused in words: tracking the interface the
#     virtual router is on, an interface that does not exist, a decrement out
#     of range.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e508
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1
UP4=198.51.100.1 UP6=2001:db8:2::1
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
UMAC4=00:00:5e:00:01:14 UMAC6=00:00:5e:00:02:14
SRV4=198.51.100.10 SRV6=2001:db8:2::10
A0=${T}a0 A1=${T}a1 B0=${T}b0 B1=${T}b1
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport $A0 $T-sw a0 lan0
vrport $A1 $T-sw a1 lan1
vrport $B0 $T-sw b0 lan0
vrport $B1 $T-sw b1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 $UP4 $SRV6/64 $UP6
conf() { # <file> <name> <port letter> <host part> <LAN group settings> <uplink group settings>
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 {
        driver afpacket;
        address 192.0.2.$4/24;
        address 2001:db8:1::$4/64;
        vrrp 10 { address $VIP4; address $VIP6; $5 }
    }
    ${T}${3}1 {
        driver afpacket;
        address 198.51.100.$4/24;
        address 2001:db8:2::$4/64;
        vrrp 20 { address $UP4; address $UP6; $6 }
    }
}
routing {
    table main {
    }
}
CONF
}
# lan|upl <socket> <port letter> <state> : the IPv4 and the IPv6 virtual router of that side
lan() { vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3"; }
upl() { vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"; }
all() { lan "$@" && upl "$@"; }
settled() { all "$S1" a active && all "$S2" b backup; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
loss() { lost_pings "$2"; between "$1" "$LOST" "$3" "$4"; }
stopcap() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
# apply <socket> <what> <set|delete> <path...> : one change, committed
apply() {
	local s=$1 d=$2; shift 2
	rc "$s" "$@" >"$RUNDIR/set.out" 2>&1 || { fail "$d: $* failed: $(head -2 "$RUNDIR/set.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
	rc "$s" diff >"$RUNDIR/plan.out" 2>&1
	rc "$s" commit >"$RUNDIR/commit.out" 2>&1 || { fail "$d: commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
	grep -q vrrp "$RUNDIR/plan.out" && ! grep -q "port restart" "$RUNDIR/plan.out" && pass "$d: committed, and the plan names no port restart" ||
		{ fail "$d: the plan is not a change to vrrp alone"; sed 's/^/    /' "$RUNDIR/plan.out"; }
}
# refused <what> <message ERE> <set path...> : neither the set nor the commit may take it
refused() {
	local d=$1 re=$2 out; shift 2
	out=$(rc "$S1" set "$@" 2>&1 && rc "$S1" commit 2>&1)
	local rcode=$?
	rc "$S1" discard >/dev/null 2>&1
	if [ $rcode = 0 ]; then fail "$d: accepted"
	elif grep -qE -- "$re" <<<"$out"; then pass "$d: refused, \"$(grep -oE -- "$re" <<<"$out" | head -1)\""
	else fail "$d: refused, but with [$(head -2 <<<"$out")], want /$re/"; fi
}
# back <seconds> : r1's link has returned; it is Backup first, then preempts in all four
back() {
	wait_for 3 all "$S1" a backup && pass "r1 is Backup first, in all four" || fail "r1 after the link came back: $(rc "$S1" show vrrp 2>&1 | head -6)"
	wait_for 8 all "$S1" a active
	between "r1 is Active again in all four, milliseconds after the link came back (3.22 s is its Active Down Interval)" "$(ms_since "$T0")" 3200 5500
	expect_eventually "r2 is Backup again in all four" 3 all "$S2" b backup
}

section "each virtual router tracks the interface of the other side"
conf "$RUNDIR/r1.conf" r1 a 2 "priority 200; track $A1;" "priority 200; track $A0;"
conf "$RUNDIR/r2.conf" r2 b 3 "track $B1;" "track $B0;"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
expect_eventually "r1 is the Active Router in all four" 10 all "$S1" a active
sleep 1.2
all "$S2" b backup && pass "r2 is Backup in all four" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
is "r1's LAN virtual router tracks its uplink port, which is up" "$(vr_tracks "$S1" $A0 10 ipv4)" "$A1:up:0"
is "  the IPv6 one the same" "$(vr_tracks "$S1" $A0 10 ipv6)" "$A1:up:0"
is "r1's uplink virtual router tracks its LAN port" "$(vr_tracks "$S1" $A1 20 ipv4)" "$A0:up:0"
expect_show "show vrrp has the table of it" "$S1" "INTERFACE +VRID +FAMILY +TRACKS +LINK +WHILE-DOWN" -- show vrrp
expect_show "  with a row for each virtual router" "$S1" "$A0 +10 +ipv6 +$A1 +up +leaves the virtual router" -- show vrrp
info "show vrrp on r1:"; rc "$S1" show vrrp 2>&1 | sed 's/^/      /'
LL1=$(vr_field "$S1" $A1 20 ipv6 source)
expect_ping "host -> server" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
expect_ping "server -> host" $T-s 192.0.2.10

section "r1's LAN link fails: its uplink virtual router leaves too, and says so"
capture $T-sw a1 "-Q in $VF" "$RUNDIR/a1.pcap"; CAPA=$_CAP_PID
capture $T-sw b1 "-Q in $VF" "$RUNDIR/b1.pcap"; CAPB=$_CAP_PID
pingloss $T-h $SRV4 6 "$RUNDIR/ping.lan"
pingloss $T-h $SRV6 6 "$RUNDIR/ping6.lan"
sleep 1
T0=$(date +%s%N)
ip -n $T-sw link set a0 down
wait_for 4 upl "$S2" b active
between "r2 is Active on the uplink, milliseconds after the LAN link went down (its skew time is 609)" "$(ms_since "$T0")" 600 1600
wait_for 8 lan "$S2" b active
between "r2 is Active on the LAN, which heard nothing (3.61 s after the last advertisement)" "$(ms_since "$T0")" 2500 4200
loss "pings host -> server lost of one every 20 ms: the LAN's Active Down Interval, no more" "$RUNDIR/ping.lan" 120 215
loss "  and over IPv6" "$RUNDIR/ping6.lan" 120 215
all "$S1" a init && pass "r1 is Init in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
is "r1's uplink virtual router is held out by $A0" "$(vr_field "$S1" $A1 20 ipv4 heldBy)/$(vr_field "$S1" $A1 20 ipv4 linkUp)" "$A0/true"
is "  and tracks it as down" "$(vr_tracks "$S1" $A1 20 ipv6)" "$A0:down:0"
expect_show "in words, on the LAN: init (link down)" "$S1" "$A0 +10 +ipv4 +init \(link down\)" -- show vrrp
expect_show "  and on the uplink: init ($A0 down)" "$S1" "$A1 +20 +ipv4 +init \($A0 down\)" -- show vrrp
expect_show "  with the tracked link shown down" "$S1" "$A1 +20 +ipv4 +$A0 +down +leaves the virtual router" -- show vrrp
sleep 1.5
stopcap $CAPA $CAPB
vdump "$RUNDIR/a1.pcap" >"$RUNDIR/a1.txt"; vdump "$RUNDIR/b1.pcap" >"$RUNDIR/b1.txt"
info "what r1 sent on the uplink from the virtual MACs, the end of it:"; grep -E " ($UMAC4|$UMAC6) > " "$RUNDIR/a1.txt" | tail -4 | sed 's/^/      /'
n=$(grep -c " advert $UMAC4 > .* 198.51.100.2 > 224.0.0.18 .* vrid=20 prio=0 " "$RUNDIR/a1.txt")
is "r1 sent one IPv4 advertisement at priority 0 on the uplink" "$n" 1
n=$(grep -c " advert $UMAC6 > .* $LL1 > ff02::12 .* vrid=20 prio=0 " "$RUNDIR/a1.txt")
is "  and one for IPv6" "$n" 1
awk -v m4="$UMAC4" -v m6="$UMAC6" '$3 == m4 || $3 == m6 { n++; if (/ prio=0 /) z++; else if (z) late++ } END { exit !(n > 2 && z == 2 && !late) }' "$RUNDIR/a1.txt" &&
	pass "nothing from a virtual MAC left r1 after them: no advertisement, ARP or neighbor advertisement" || fail "r1 went on sending from a virtual MAC after its priority 0 advertisements"
grep -q " advert $UMAC4 > .* 198.51.100.3 > 224.0.0.18 .* vrid=20 prio=100 " "$RUNDIR/b1.txt" && pass "r2 advertises on the uplink, at priority 100" || fail "no advertisement from r2 on the uplink"
n=$(grep -cE " arp $UMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$UP4,$UMAC4 target=$UP4,$UMAC4 gratuitous$" "$RUNDIR/b1.txt")
is "r2 sent its gratuitous ARP for $UP4" "$n" 1
is "r2 counts the priority 0 advertisement on the uplink" "$(vr_field "$S2" $B1 20 ipv4 counters.priorityZeroRx)" 1
is "  and none on the LAN: that side went silent" "$(( $(vr_field "$S2" $B0 10 ipv4 counters.priorityZeroRx) + 0 ))" 0
expect_ping "host -> server, through r2 both ways" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
expect_ping "server -> host" $T-s 192.0.2.10
expect_ping "server -> its virtual gateway" $T-s $UP4

section "the link returns: Backup first, then r1 preempts on both sides"
pingloss $T-h $SRV4 7 "$RUNDIR/ping.lanup"
pingloss $T-h $SRV6 7 "$RUNDIR/ping6.lanup"
sleep 0.5
T0=$(date +%s%N)
ip -n $T-sw link set a0 up
back
loss "pings host -> server lost over the return" "$RUNDIR/ping.lanup" 0 10
loss "  and over IPv6" "$RUNDIR/ping6.lanup" 0 10
is "nothing holds r1's uplink virtual router now" "$(vr_field "$S1" $A1 20 ipv4 heldBy)/$(vr_tracks "$S1" $A1 20 ipv4)" "/$A0:up:0"

section "r1's uplink fails: the hosts are told, and have a gateway again after the skew time"
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0.pcap"; CAPA=$_CAP_PID
pingloss $T-h $VIP4 4 "$RUNDIR/ping.gw"
pingloss $T-h $VIP6 4 "$RUNDIR/ping6.gw"
pingloss $T-h $SRV4 6 "$RUNDIR/ping.upl"
sleep 1
T0=$(date +%s%N)
ip -n $T-sw link set a1 down
wait_for 4 lan "$S2" b active
between "r2 is Active on the LAN, milliseconds after the uplink went down" "$(ms_since "$T0")" 600 1600
wait_for 8 upl "$S2" b active
between "r2 is Active on the uplink (3.61 s after the last advertisement)" "$(ms_since "$T0")" 2500 4200
loss "pings host -> its gateway lost of one every 20 ms (0.61 s is 30)" "$RUNDIR/ping.gw" 20 80
loss "  and over IPv6" "$RUNDIR/ping6.gw" 20 80
loss "pings host -> server lost: the uplink's Active Down Interval" "$RUNDIR/ping.upl" 120 215
expect_show "r1 on the LAN: init ($A1 down)" "$S1" "$A0 +10 +ipv4 +init \($A1 down\)" -- show vrrp
expect_show "  on the uplink: init (link down)" "$S1" "$A1 +20 +ipv4 +init \(link down\)" -- show vrrp
stopcap $CAPA
vdump "$RUNDIR/a0.pcap" >"$RUNDIR/a0.txt"
n=$(grep -c " advert $VMAC4 > .* 192.0.2.2 > 224.0.0.18 .* vrid=10 prio=0 " "$RUNDIR/a0.txt")
is "r1 sent one IPv4 advertisement at priority 0 on the LAN" "$n" 1
n=$(grep -c " advert $VMAC6 > .* > ff02::12 .* vrid=10 prio=0 " "$RUNDIR/a0.txt")
is "  and one for IPv6" "$n" 1
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
T0=$(date +%s%N)
ip -n $T-sw link set a1 up
back

section "track with a decrement, by commit: the priority drops, the router stays in the group"
TX0=$(vr_field "$S1" $A0 10 ipv4 counters.advertsTx); BA0=$(vr_field "$S1" $A0 10 ipv4 counters.becameActive)
apply "$S1" "decrement 150 on the LAN" set interfaces $A0 vrrp 10 track $A1 decrement 150
sleep 1.2
[ "$(vr_field "$S1" $A0 10 ipv4 state)" = active ] && [ "$(vr_field "$S1" $A0 10 ipv4 counters.becameActive)" = "$BA0" ] && [ "$(vr_field "$S1" $A0 10 ipv4 counters.advertsTx)" -gt "$TX0" ] &&
	pass "the virtual router was not restarted: still Active, its counters went on" || fail "the commit disturbed the virtual router: [$(vr_field "$S1" $A0 10 ipv4 state)] becameActive $BA0 then [$(vr_field "$S1" $A0 10 ipv4 counters.becameActive)]"
is "it tracks the uplink port with a decrement now" "$(vr_tracks "$S1" $A0 10 ipv4)" "$A1:up:150"
expect_show "show vrrp says what that does" "$S1" "$A0 +10 +ipv4 +$A1 +up +priority -150" -- show vrrp
is "priority 200 while the uplink is up" "$(vr_field "$S1" $A0 10 ipv4 priority)/$(vr_field "$S1" $A0 10 ipv4 configuredPriority)" "200/200"
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0d.pcap"; CAPA=$_CAP_PID
pingloss $T-h $VIP4 6 "$RUNDIR/ping.dec"
sleep 1
T0=$(date +%s%N)
ip -n $T-sw link set a1 down
wait_for 3 vr_is "$S1" $A0 10 ipv4 priority 50
between "r1 advertises priority 50, milliseconds after the uplink went down" "$(ms_since "$T0")" 0 1000
is "  50 of 200" "$(vr_field "$S1" $A0 10 ipv4 priority)/$(vr_field "$S1" $A0 10 ipv4 configuredPriority)/$(vr_field "$S1" $A0 10 ipv6 priority)" "50/200/50"
expect_show "  in words" "$S1" "$A0 +10 +ipv4 +(active|backup) +[0-9a-z]+ +50 \(of 200\)" -- show vrrp
lan "$S1" a active && pass "r1 is still Active on the LAN: it has not left" || fail "r1 on the LAN: [$(vr_field "$S1" $A0 10 ipv4 state)]"
wait_for 8 lan "$S2" b active
between "r2 is Active on the LAN: it ignores priority 50 and waits out its Active Down Interval" "$(ms_since "$T0")" 2500 4700
expect_eventually "r1 is Backup on the LAN, not Init" 3 lan "$S1" a backup
is "r1 names r2 as the Active Router, at priority 100" "$(vr_field "$S1" $A0 10 ipv4 active.address)/$(vr_field "$S1" $A0 10 ipv4 active.priority)" "192.0.2.3/100"
loss "pings host -> its gateway lost: none, r1 answered until r2 took over" "$RUNDIR/ping.dec" 0 10
stopcap $CAPA
vdump "$RUNDIR/a0d.pcap" >"$RUNDIR/a0d.txt"
n=$(grep -c " advert $VMAC4 > .* 192.0.2.2 > 224.0.0.18 .* vrid=10 prio=50 " "$RUNDIR/a0d.txt")
between "IPv4 advertisements from r1 at priority 50 on the wire" "$n" 2 5
n=$(grep -c " advert $VMAC6 > .* vrid=10 prio=50 " "$RUNDIR/a0d.txt")
between "  and IPv6 ones" "$n" 2 5
n=$(grep -c " vrid=10 prio=0 " "$RUNDIR/a0d.txt")
is "and none at priority 0" "$n" 0
expect_eventually "r2 is Active on the uplink too" 5 upl "$S2" b active
expect_ping "host -> server through r2" $T-h $SRV4
pingloss $T-h $SRV4 7 "$RUNDIR/ping.decup"
sleep 0.5
T0=$(date +%s%N)
ip -n $T-sw link set a1 up
wait_for 3 vr_is "$S1" $A0 10 ipv4 priority 200 && pass "the uplink is back: priority 200 again" || fail "r1's priority is [$(vr_field "$S1" $A0 10 ipv4 priority)]"
wait_for 8 all "$S1" a active
between "r1 is Active again in all four, milliseconds after the link came back" "$(ms_since "$T0")" 3200 5500
expect_eventually "r2 is Backup again in all four" 3 all "$S2" b backup
loss "pings host -> server lost over the return" "$RUNDIR/ping.decup" 0 10

section "a decrement too small moves nothing: the gateway stays on a router with no uplink"
apply "$S1" "decrement 50 on the LAN" set interfaces $A0 vrrp 10 track $A1 decrement 50
is "one track, replaced in place" "$(vr_tracks "$S1" $A0 10 ipv4)" "$A1:up:50"
BA2=$(vr_field "$S2" $B0 10 ipv4 counters.becameActive)
ip -n $T-sw link set a1 down
sleep 5.5   # longer than r2's Active Down Interval, 3.61 s
is "r1 is still Active on the LAN, at priority 150" "$(vr_field "$S1" $A0 10 ipv4 state)/$(vr_field "$S1" $A0 10 ipv4 priority)" "active/150"
is "r2 is still Backup there, and names r1 at 150" "$(vr_field "$S2" $B0 10 ipv4 state)/$(vr_field "$S2" $B0 10 ipv4 active.priority)/$(vr_field "$S2" $B0 10 ipv4 counters.becameActive)" "backup/150/$BA2"
upl "$S2" b active && pass "the uplink's virtual router is on r2" || fail "r2 on the uplink: [$(vr_field "$S2" $B1 20 ipv4 state)]"
expect_ping "the host reaches its gateway" $T-h $VIP4
if innns $T-h ping -c4 -i0.2 -W1 $SRV4 >/dev/null 2>&1; then fail "host -> server works with the gateway on a router that has no uplink: the lab cannot see what track is for"
else pass "host -> server is lost: this is the failure that track is for"; fi

section "track deleted, by commit"
ip -n $T-sw link set a1 up
wait_for 10 all "$S1" a active && pass "the uplink is back, r1 is Active in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
apply "$S1" "no track on the LAN" delete interfaces $A0 vrrp 10 track $A1
is "the LAN virtual router tracks nothing" "$(vr_tracks "$S1" $A0 10 ipv4)/$(vr_tracks "$S1" $A0 10 ipv6)" "/"
is "the uplink one still tracks the LAN port" "$(vr_tracks "$S1" $A1 20 ipv4)" "$A0:up:0"
rc "$S1" show vrrp 2>/dev/null | grep -qE "^$A0 +10 +ipv[46] +$A1 " && fail "show vrrp still lists a track for the LAN" || pass "show vrrp lists none for the LAN"
rc "$S1" show config 2>/dev/null | grep -q "track $A0;" && ! rc "$S1" show config 2>/dev/null | grep -q "track $A1" &&
	pass "the configuration says the same" || fail "show config: $(rc "$S1" show config 2>&1 | grep -n track)"
TX0=$(vr_field "$S1" $A0 10 ipv4 counters.advertsTx)
ip -n $T-sw link set a1 down
sleep 2.2
is "the uplink fails: the LAN virtual router is Active at priority 200 as before" "$(vr_field "$S1" $A0 10 ipv4 state)/$(vr_field "$S1" $A0 10 ipv4 priority)/$(vr_field "$S1" $A0 10 ipv6 state)" "active/200/active"
[ "$(vr_field "$S1" $A0 10 ipv4 counters.advertsTx)" -ge $((TX0 + 2)) ] && pass "  and went on advertising" || fail "  advertsTx $TX0 then [$(vr_field "$S1" $A0 10 ipv4 counters.advertsTx)]"
upl "$S1" a init && pass "  while the uplink one is Init, its own link down" || fail "r1 on the uplink: [$(vr_field "$S1" $A1 20 ipv4 state)]"
ip -n $T-sw link set a1 up
expect_eventually "the uplink is back: r1 is Active in all four, r2 Backup" 10 settled

section "what cannot work is refused"
refused "the interface the virtual router is on" "track $A0: that is the interface the virtual router is on" interfaces $A0 vrrp 10 track $A0
refused "an interface that does not exist" "track nope0: no such interface" interfaces $A0 vrrp 10 track nope0
refused "a decrement of 255" "decrement .*1-254" interfaces $A0 vrrp 10 track $A1 decrement 255
refused "a decrement of 0" "decrement .*1-254" interfaces $A0 vrrp 10 track $A1 decrement 0
is "none of it reached the virtual router" "$(vr_tracks "$S1" $A0 10 ipv4)/$(vr_field "$S1" $A0 10 ipv4 state)" "/active"
all "$S1" a active && all "$S2" b backup && pass "r1 is Active and r2 Backup in all four at the end" || fail "the states at the end: $(rc "$S1" show vrrp 2>&1 | head -6)"

finish
