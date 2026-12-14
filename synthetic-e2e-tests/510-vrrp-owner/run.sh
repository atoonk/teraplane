#!/usr/bin/env bash
# Lab 510 - VRRP: the address owner, and `accept off`.
#
#   h (192.0.2.10) --- lan0 ---+--- a0 [ r1, owner ] a1 ---+--- lan1 --- s (198.51.100.10)
#                              +--- b0 [ r2        ] b1 ---+
#                              +--- x0  (frames made by hand)
#                              +--- k0  (keepalived, when it is installed)
#
# r1 has the virtual addresses as its own interface addresses: 192.0.2.1,
# 2001:db8:1::1 and the link-local fe80::1. That makes it the address owner
# (RFC 9568 section 1.2): priority 255, Active whenever it is up, and nothing
# anyone advertises changes that. r2 lists the same three addresses and has
# none of them.
#
# What the lab shows:
#   - the owner is Active the moment it starts, without waiting out an Active
#     Down Interval, and advertises priority 255 from the virtual MAC;
#   - a second router stays Backup beside it;
#   - what makes no sense for an owner is refused in words: another priority,
#     `preempt off`, `accept off`, `track`, a group of which it owns only
#     some addresses, an IPv6 group without its link-local address; and
#     priority 255 on a router that owns nothing;
#   - the owner stopped, the Backup takes over all three addresses, the
#     link-local one included, and answers pings to them;
#   - with `accept off`, set by commit on the Active Router without a state
#     change, it still answers ARP and neighbor solicitations for the
#     addresses and forwards for them, and drops what is sent to them
#     (counted as vrrp-address);
#   - the owner started again is Active at once, and the Backup gives way;
#   - the version 3 IPv4 checksum (lab 505 has the story): the owner drops
#     every advertisement it hears, but it still learns the checksum form
#     from one, and answers it at once. Without that an owner beside a router
#     that takes only the pseudo-header form is never heard, and the LAN has
#     two Active Routers for good. Shown with frames made by hand, in both
#     directions, and with keepalived when it is installed.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e510
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
A0=${T}a0 A1=${T}a1 B0=${T}b0 B1=${T}b1
VIP4=192.0.2.1 VIP6=2001:db8:1::1 OLL=fe80::1
UP4=198.51.100.1 UP6=2001:db8:2::1
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
UMAC4=00:00:5e:00:01:14 UMAC6=00:00:5e:00:02:14
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport $A0 $T-sw a0 lan0
vrport $A1 $T-sw a1 lan1
vrport $B0 $T-sw b0 lan0
vrport $B1 $T-sw b1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 $UP4 $SRV6/64 $UP6
# a port for frames made by hand
ip -n $T-sw link add x0 type veth peer name x0p
ip -n $T-sw link set x0 master lan0
ip -n $T-sw link set x0 up
ip -n $T-sw link set x0p up
cat >"$RUNDIR/r1.conf" <<CONF
system {
    hostname r1;
}
interfaces {
    $A0 {
        driver afpacket;
        address $VIP4/24;
        address $VIP6/64;
        address $OLL/64;
        vrrp 10 { address $VIP4; address $VIP6; address $OLL; }
    }
    $A1 {
        driver afpacket;
        address $UP4/24;
        address $UP6/64;
        address $OLL/64;
        vrrp 20 { address $UP4; address $UP6; address $OLL; }
    }
}
routing {
    table main {
    }
}
CONF
cat >"$RUNDIR/r2.conf" <<CONF
system {
    hostname r2;
}
interfaces {
    $B0 {
        driver afpacket;
        address 192.0.2.3/24;
        address 2001:db8:1::3/64;
        vrrp 10 { address $VIP4; address $VIP6; address $OLL; }
    }
    $B1 {
        driver afpacket;
        address 198.51.100.3/24;
        address 2001:db8:2::3/64;
        vrrp 20 { address $UP4; address $UP6; address $OLL; }
    }
}
routing {
    table main {
    }
}
CONF
# all <socket> <port letter> <state> : all four virtual routers of a router
all() {
	vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3" &&
		vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"
}
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
stopcap() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
ctr() { rc "$1" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v c="$2" '$1 == "drop" && $2 == c { n = $3 } END { print n + 0 }'; }
num() { echo $(( $(vr_field "$@") + 0 )); }
# apply <socket> <what> <set|delete> <path...> : one change, committed
apply() {
	local s=$1 d=$2; shift 2
	rc "$s" "$@" >"$RUNDIR/set.out" 2>&1 || { fail "$d: $* failed: $(head -2 "$RUNDIR/set.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
	rc "$s" diff >"$RUNDIR/plan.out" 2>&1
	rc "$s" commit >"$RUNDIR/commit.out" 2>&1 || { fail "$d: commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$s" discard >/dev/null 2>&1; return 1; }
	grep -q vrrp "$RUNDIR/plan.out" && ! grep -q "port restart" "$RUNDIR/plan.out" && pass "$d: committed, and the plan names no port restart" ||
		{ fail "$d: the plan is not a change to vrrp alone"; sed 's/^/    /' "$RUNDIR/plan.out"; }
}
# refused <socket> <what> <message ERE> <set|delete> <path...> : neither the
# edit nor the commit may take it
refused() {
	local s=$1 d=$2 re=$3 out; shift 3
	out=$(rc "$s" "$@" 2>&1 && rc "$s" commit 2>&1)
	local rcode=$?
	rc "$s" discard >/dev/null 2>&1
	if [ $rcode = 0 ]; then fail "$d: accepted"
	elif grep -qE -- "$re" <<<"$out"; then pass "$d: refused, \"$(grep -oE -- "$re" <<<"$out" | head -1)\""
	else fail "$d: refused, but with [$(head -2 <<<"$out")], want /$re/"; fi
}

section "the address owner is Active the moment it starts"
capture $T-h eth0 "$VF" "$RUNDIR/h1.pcap"; CAP=$_CAP_PID
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
wait_for 3 all "$S1" a active
between "r1 is Active in all four virtual routers, milliseconds after its start (no Active Down Interval to wait out)" "$(ms_since "$T0")" 0 1500
is "show vrrp: it is the owner" "$(vr_field "$S1" $A0 10 ipv4 owner)/$(vr_field "$S1" $A0 10 ipv6 owner)" true/true
is "its priority is 255, with none configured" "$(vr_field "$S1" $A0 10 ipv4 priority)/$(vr_field "$S1" $A0 10 ipv6 priority)" 255/255
is "it preempts and accepts" "$(vr_field "$S1" $A0 10 ipv4 preempt)/$(vr_field "$S1" $A0 10 ipv4 accept)" true/true
is "the IPv6 virtual router holds the configured link-local address, not a derived one" "$(vr_field "$S1" $A0 10 ipv6 addresses)" "['$OLL', '$VIP6']"
expect_show "show vrrp says so in words" "$S1" "$A0 +10 +ipv4 +active \(owner\) .* 255 +this router +192\.0\.2\.1" -- show vrrp
sleep 2.5
stopcap $CAP
vdump "$RUNDIR/h1.pcap" >"$RUNDIR/h1.txt"
info "what the host saw from the virtual MACs:"; grep -E " ($VMAC4|$VMAC6) > " "$RUNDIR/h1.txt" | sed 's/^/      /'
want4="advert $VMAC4 > 01:00:5e:00:00:12 vlan=- $VIP4 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=255 int=1.00 addrs=$VIP4 csum=message len=46"
want6="advert $VMAC6 > 33:33:00:00:00:12 vlan=- $OLL > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=255 int=1.00 addrs=$OLL,$VIP6 csum=pseudo len=94"
n4=$(grep -cF "$want4" "$RUNDIR/h1.txt"); n6=$(grep -cF "$want6" "$RUNDIR/h1.txt"); nall=$(grep -c " advert " "$RUNDIR/h1.txt")
info "IPv4: $want4"
info "IPv6: $want6"
between "IPv4 advertisements at priority 255, from the virtual address itself" "$n4" 2 4
between "IPv6 advertisements at priority 255, from the link-local address" "$n6" 2 4
[ "$nall" = $((n4 + n6)) ] && pass "and no advertisement of any other form" || { fail "$((nall - n4 - n6)) advertisements of another form"; grep " advert " "$RUNDIR/h1.txt" | grep -vF "$want4" | grep -vF "$want6" | head -4; }
n=$(grep -cE "^[0-9.]+ arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/h1.txt")
[ "$n" = 1 ] && pass "one gratuitous ARP for $VIP4, from and naming the virtual MAC" || fail "$n gratuitous ARPs for $VIP4 in the expected form, want 1"
for a in $OLL $VIP6; do
	n=$(grep -cE "^[0-9.]+ na $VMAC6 > 33:33:00:00:00:01 vlan=- $a > ff02::1 hlim=255 target=$a flags=R-O tlla=$VMAC6$" "$RUNDIR/h1.txt")
	[ "$n" = 1 ] && pass "one unsolicited neighbor advertisement for $a (router, override, the virtual MAC)" || fail "$n neighbor advertisements for $a in the expected form, want 1"
done

section "a second router stays Backup beside the owner"
capture $T-sw b0 "-Q in $VF" "$RUNDIR/b0in.pcap"; CAPB=$_CAP_PID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
sleep 5.5   # longer than r2's Active Down Interval, 3.61 s
stopcap $CAPB
all "$S2" b backup && pass "r2 is Backup in all four after 5.5 s" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
all "$S1" a active && pass "r1 is still Active in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
is "r2 names $VIP4 at priority 255 as the Active Router" "$(vr_field "$S2" $B0 10 ipv4 active.address)/$(vr_field "$S2" $B0 10 ipv4 active.priority)" "$VIP4/255"
is "and $OLL for IPv6" "$(vr_field "$S2" $B0 10 ipv6 active.address)/$(vr_field "$S2" $B0 10 ipv6 active.priority)" "$OLL/255"
is "r2 is no owner: priority 100" "$(vr_field "$S2" $B0 10 ipv4 owner)/$(vr_field "$S2" $B0 10 ipv4 priority)" "/100"
n=$(vdump "$RUNDIR/b0in.pcap" | grep -cE " (advert|na) | gratuitous$")
[ "$n" = 0 ] && pass "nothing left r2 for the virtual router" || { fail "$n advertisements, gratuitous ARPs or neighbor advertisements left r2 while it was Backup"; vdump "$RUNDIR/b0in.pcap" | head -5; }

section "hosts use the owner"
capture $T-s eth0 "arp or icmp6" "$RUNDIR/s1.pcap"; CAP=$_CAP_PID
expect_ping "host -> server through $VIP4" $T-h $SRV4
expect_ping6 "host -> server through $VIP6" $T-h $SRV6
stopcap $CAP
vdump "$RUNDIR/s1.pcap" >"$RUNDIR/s1.txt"
# An owner has no other address to ask from, so it asks from the one it owns,
# and with the virtual MAC: a host that hears the question learns the same
# MAC for the address that the answer to its own question gives it.
n=$(grep -cE " arp $UMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$UP4,$UMAC4 target=$SRV4,00:00:00:00:00:00$" "$RUNDIR/s1.txt")
[ "$n" -ge 1 ] && pass "the owner asks for the server's MAC from $UP4 and the virtual MAC" || { fail "no ARP request for $SRV4 from $UP4 at $UMAC4"; grep " arp " "$RUNDIR/s1.txt" | head -4; }
n=$(grep -cE " ns $UMAC6 > 33:33:ff:00:00:10 vlan=- $UP6 > ff02::1:ff00:10 hlim=255 target=$SRV6 slla=$UMAC6$" "$RUNDIR/s1.txt")
[ "$n" -ge 1 ] && pass "and with a neighbor solicitation from $UP6 and the IPv6 virtual MAC" || { fail "no neighbor solicitation for $SRV6 from $UP6 at $UMAC6"; grep " ns " "$RUNDIR/s1.txt" | head -4; }
# The errors it sends come from the owned address too: it is the hop a
# traceroute shows.
out=$(innns $T-h ping -n -c 1 -W 2 -t 1 $SRV4 2>&1)
grep -q "^From $VIP4 .*Time to live exceeded" <<<"$out" && pass "a packet that expires at the owner is reported from $VIP4" || fail "no time exceeded from $VIP4: [$(grep -E "^From|packets" <<<"$out" | head -2 | tr '\n' ' ')]"
sleep 0.2   # time exceeded is limited to 20 a second
out=$(innns $T-h ping -6 -n -c 1 -W 2 -t 1 $SRV6 2>&1)
grep -q "^From $VIP6 .*Time exceeded: Hop limit" <<<"$out" && pass "and from $VIP6 for IPv6" || fail "no time exceeded from $VIP6: [$(grep -E "^From|packets" <<<"$out" | head -2 | tr '\n' ' ')]"
expect_ping "host -> $VIP4" $T-h $VIP4
expect_ping6 "host -> $VIP6" $T-h $VIP6
expect_ping6 "host -> $OLL on its link" $T-h $OLL%eth0
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4: the owner answers ARP with the virtual MAC too" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
innns $T-h ip -6 neigh show $VIP6 | grep -q "lladdr $VMAC6 router" && pass "and at $VMAC6 for IPv6, marked as a router" || fail "the host has $VIP6 at [$(innns $T-h ip -6 neigh show $VIP6)]"
# The addresses are the owner's own in every way: what is sent to them goes
# where anything for the router goes, not to the short list VRRP keeps for
# an address it only holds (ping, and a counted drop for the rest).
D0=$(ctr "$S1" vrrp-address); L0=$(ctr "$S1" local-delivery)
tcp_connect $T-h $VIP4 179; tcp_connect $T-h $VIP6 179
is "TCP to the owner's addresses is counted as to any address of the router (local-delivery), not as vrrp-address" \
	"$(( $(ctr "$S1" vrrp-address) - D0 ))/$([ $(( $(ctr "$S1" local-delivery) - L0 )) -ge 2 ] && echo counted)" 0/counted

section "what makes no sense for an owner is refused"
refused "$S1" "another priority" "address owner: priority 255, not 100" set interfaces $A0 vrrp 10 priority 100
refused "$S1" "preempt off" "always preempts and always accepts" set interfaces $A0 vrrp 10 preempt off
refused "$S1" "accept off" "always preempts and always accepts" set interfaces $A0 vrrp 10 accept off
refused "$S1" "track" "whatever another interface does; remove .track." set interfaces $A0 vrrp 10 track $A1
refused "$S1" "an address it does not own in the same group" "some of its addresses are the interface's own and some are not" set interfaces $A0 vrrp 10 address 192.0.2.9
refused "$S1" "an IPv6 group without its link-local address" "an IPv6 address owner needs its link-local address" delete interfaces $A0 vrrp 10 address $OLL
refused "$S2" "priority 255 on a router that owns none of the addresses" "priority 255 is the address owner's" set interfaces $B0 vrrp 10 priority 255
all "$S1" a active && all "$S2" b backup && pass "and nothing moved" || fail "a refused change moved something"

section "the owner stops: the Backup takes over all three addresses"
capture $T-h eth0 "$VF" "$RUNDIR/h3.pcap"; CAP=$_CAP_PID
pingloss $T-h $SRV4 4 "$RUNDIR/ping.term"
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all four, milliseconds after the signal (its skew time is 609)" "$(ms_since "$T0")" 600 1600
lost_pings "$RUNDIR/ping.term"
between "pings lost of one every 20 ms" "$LOST" 20 80
stopcap $CAP
vdump "$RUNDIR/h3.pcap" >"$RUNDIR/h3.txt"
n=$(grep -c " advert .* $VIP4 > .* prio=0 " "$RUNDIR/h3.txt")
[ "$n" = 1 ] && pass "the owner said it was stopping: one IPv4 advertisement at priority 0" || fail "$n IPv4 advertisements at priority 0, want 1"
grep -q " advert $VMAC4 > .* 192.0.2.3 > 224.0.0.18 .* prio=100 .* addrs=$VIP4 " "$RUNDIR/h3.txt" && pass "r2 advertises $VIP4 from the same virtual MAC, at priority 100" || fail "no such advertisement from r2"
grep -q " advert $VMAC6 > .* prio=100 .* addrs=$OLL,$VIP6 " "$RUNDIR/h3.txt" && pass "and $OLL with $VIP6" || fail "no IPv6 advertisement from r2 with both addresses"
for a in $OLL $VIP6; do
	n=$(awk '/prio=0 /{z = 1} z' "$RUNDIR/h3.txt" | grep -cE " na $VMAC6 > 33:33:00:00:00:01 vlan=- $a > ff02::1 hlim=255 target=$a flags=R-O tlla=$VMAC6$")
	[ "$n" = 1 ] && pass "r2 sent its neighbor advertisement for $a" || fail "$n neighbor advertisements for $a after the takeover, want 1"
done
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
innns $T-h ip neigh flush dev eth0
expect_ping "host -> $VIP4, now on r2" $T-h $VIP4
expect_ping6 "host -> $VIP6" $T-h $VIP6
expect_ping6 "host -> $OLL on its link" $T-h $OLL%eth0
D0=$(ctr "$S2" vrrp-address)
tcp_connect $T-h $VIP4 179; tcp_connect $T-h $VIP6 179
n=$(( $(ctr "$S2" vrrp-address) - D0 ))
[ "$n" -ge 2 ] && pass "r2 only holds the addresses: TCP to them is dropped and counted as vrrp-address (+$n)" || fail "vrrp-address rose by $n on r2 for TCP to the addresses, want 2 or more"
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6

section "accept off: the Active Router forwards for the addresses and answers nothing sent to them"
apply "$S2" "accept off on the LAN" set interfaces $B0 vrrp 10 accept off
is "show vrrp: accept is off, for both families" "$(vr_field "$S2" $B0 10 ipv4 accept)/$(vr_field "$S2" $B0 10 ipv6 accept)" false/false
is "r2 is still Active, and became Active once" "$(vr_field "$S2" $B0 10 ipv4 state)/$(num "$S2" $B0 10 ipv4 counters.becameActive)" active/1
is "the other virtual router still accepts" "$(vr_field "$S2" $B1 20 ipv4 accept)" true
innns $T-h ip neigh flush dev eth0
capture $T-h eth0 "arp or icmp6" "$RUNDIR/h4.pcap"; CAP=$_CAP_PID
D0=$(ctr "$S2" vrrp-address)
expect_noping "host -> $VIP4 is not answered" $T-h $VIP4
expect_noping6 "host -> $VIP6 is not answered" $T-h $VIP6
expect_noping6 "host -> $OLL is not answered" $T-h $OLL%eth0
n=$(( $(ctr "$S2" vrrp-address) - D0 ))
[ "$n" -ge 3 ] && pass "r2 counts the pings as vrrp-address drops (+$n)" || fail "vrrp-address rose by $n on r2, want 3 or more"
stopcap $CAP
vdump "$RUNDIR/h4.pcap" >"$RUNDIR/h4.txt"
grep -q " arp $VMAC4 > .* op=reply sender=$VIP4,$VMAC4 " "$RUNDIR/h4.txt" && pass "it still answers ARP for $VIP4, with the virtual MAC" || fail "no ARP reply for $VIP4"
for a in $VIP6 $OLL; do
	grep -qE " na $VMAC6 > .* target=$a flags=RS[O-] tlla=$VMAC6$" "$RUNDIR/h4.txt" && pass "and neighbor solicitations for $a" || fail "no solicited neighbor advertisement for $a"
done
expect_ping "host -> server through $VIP4, still" $T-h $SRV4
expect_ping6 "host -> server through $VIP6, still" $T-h $SRV6
expect_ping "server -> its own gateway, where accept is on" $T-s $UP4
apply "$S2" "accept on again" delete interfaces $B0 vrrp 10 accept
expect_ping "host -> $VIP4 is answered again" $T-h $VIP4
expect_ping6 "host -> $VIP6 is answered again" $T-h $VIP6

section "the owner starts again: Active at once, and the Backup gives way"
pingloss $T-h $SRV4 5 "$RUNDIR/ping.back"
pingloss $T-h $SRV6 5 "$RUNDIR/ping6.back"
sleep 0.5
rm -f "$S1"
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
wait_for 3 all "$S1" a active
between "r1 is Active in all four, milliseconds after its start" "$(ms_since "$T0")" 0 1500
expect_eventually "r2 is Backup in all four" 3 all "$S2" b backup
lost_pings "$RUNDIR/ping.back"
between "pings lost over the owner's return" "$LOST" 0 10
lost_pings "$RUNDIR/ping6.back"
between "and over IPv6" "$LOST" 0 10
is "r2 became Active once in all this" "$(num "$S2" $B0 10 ipv4 counters.becameActive)" 1

section "the owner and the other checksum form"
# One advertisement from 192.0.2.4, a router that does not exist: version 3,
# VRID 10, priority 100, sent from the virtual MAC as a router that believes
# it is Active sends it. <form> is pseudo, message or bad.
inject() { # <form>
	innns $T-sw python3 - x0p "$1" <<'PY'
import struct, sys
from scapy.all import Ether, IP, Raw, sendp
port, form = sys.argv[1:3]
src, dst = "192.0.2.4", "224.0.0.18"
def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def ip4(a):
    return bytes(int(x) for x in a.split("."))
body = bytes([0x31, 10, 100, 1]) + struct.pack("!HH", 100, 0) + ip4("192.0.2.1")
pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 112, len(body))
c = {"pseudo": csum(pseudo + body), "message": csum(body), "bad": csum(body) ^ 0x5555}[form]
body = body[:6] + struct.pack("!H", c) + body[8:]
sendp(Ether(src="00:00:5e:00:01:0a", dst="01:00:5e:00:00:12") / IP(src=src, dst=dst, ttl=255, tos=0xc0, proto=112) / Raw(body), iface=port, verbose=False)
PY
}
# heard <form> <what the owner must send next> <csum as read back> [times] :
# one advertisement in (or <times>, a second apart), and what follows the last
heard() {
	local form=$1 want=$2 times=${4:-1} od rx i
	od=$(num "$S1" $A0 10 ipv4 counters.ownerDiscards)
	capture $T-sw lan0 "vrrp" "$RUNDIR/x.$form.pcap"; CAP=$_CAP_PID
	inject "$form"
	for ((i = 1; i < times; i++)); do sleep 1; inject "$form"; done
	sleep 2.3
	stopcap $CAP
	vdump "$RUNDIR/x.$form.pcap" | grep " advert .* vrid=10 " >"$RUNDIR/x.$form.txt"
	is "the frame as sent: read back as csum=$3" "$(grep -c " 192.0.2.4 > .* csum=$3 " "$RUNDIR/x.$form.txt")" "$times"
	XOD=$(( $(num "$S1" $A0 10 ipv4 counters.ownerDiscards) - od ))
	XGAP=$(awk '/ 192.0.2.4 > / { k = $1; s = 1; next } s && / 192.0.2.1 > / { printf "%d\n", ($1 - k) * 1000; exit }' "$RUNDIR/x.$form.txt")
	# the owner's advertisements after the last one in
	awk '/ 192.0.2.4 > / { n = 0; k = 1; next } k && / 192.0.2.1 > / { l[n++] = $0 } END { for (i = 0; i < n; i++) print l[i] }' "$RUNDIR/x.$form.txt" >"$RUNDIR/x.$form.after"
	XAFTER=$(grep -c . "$RUNDIR/x.$form.after")
	XWANT=$(grep -c " csum=$want " "$RUNDIR/x.$form.after")
}
is "the owner sends the RFC form to begin with" "$(vr_field "$S1" $A0 10 ipv4 checksum)" rfc
heard pseudo pseudo pseudo
is "an advertisement with the pseudo-header: the owner drops it as any other" "$XOD" 1
is "and sends that form from then on" "$(vr_field "$S1" $A0 10 ipv4 checksum)" pseudo-header
[ "$XAFTER" -ge 2 ] && [ "$XAFTER" = "$XWANT" ] && pass "all $XAFTER of its advertisements after it are in that form" || fail "$XWANT of $XAFTER advertisements after it have the pseudo-header"
[ -n "$XGAP" ] && between "the first of them, milliseconds later: an answer, not the next one due" "${XGAP:-9999}" 0 200 || fail "the owner sent nothing after it"
expect_show "show vrrp says so" "$S1" "$A0 vrrp 10 ipv4: sends the checksum with an IPv4 pseudo-header, as its peer does" -- show vrrp
all "$S1" a active && pass "the owner is still Active in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
all "$S2" b backup && pass "r2, which takes both forms, is still Backup" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
D0=$(rc "$S1" -json show vrrp | python3 -c 'import json, sys; print(sum(x["packets"] for x in json.load(sys.stdin).get("discards") or []))')
heard bad pseudo BAD
D1=$(rc "$S1" -json show vrrp | python3 -c 'import json, sys; print(sum(x["packets"] for x in json.load(sys.stdin).get("discards") or []))')
is "a bad checksum changes nothing: not a peer's advertisement ($XOD), one discard more" "$XOD/$((D1 - D0))/$(vr_field "$S1" $A0 10 ipv4 checksum)" 0/1/pseudo-header
# Back is another matter: the routers that send the pseudo-header take
# nothing else, and one frame from any host must not cut them off.
heard message pseudo message
is "one advertisement in the RFC form: dropped, and the form stays" "$XOD/$(vr_field "$S1" $A0 10 ipv4 checksum)" 1/pseudo-header
[ "$XAFTER" -ge 2 ] && [ "$XAFTER" = "$XWANT" ] && pass "all $XAFTER of its advertisements after it still have the pseudo-header" || fail "$XWANT of $XAFTER advertisements after it have the pseudo-header"
sleep 3   # that one is forgotten three intervals on
heard message message message 2
is "the same router again a second later did not hear the answer: back to the RFC form" "$XOD/$(vr_field "$S1" $A0 10 ipv4 checksum)" 2/rfc
[ "$XAFTER" -ge 2 ] && [ "$XAFTER" = "$XWANT" ] && pass "all $XAFTER of its advertisements after it are in the RFC form" || fail "$XWANT of $XAFTER advertisements after it are in the RFC form"
expect_ping "host -> server through the owner, after all that" $T-h $SRV4

section "keepalived beside the owner"
if ! command -v keepalived >/dev/null 2>&1; then
	info "keepalived is not installed: skipped (the frames made by hand above say the same)"
else
	info "$(keepalived --version 2>&1 | head -1)"
	K=$T-k
	nsadd $K
	innns $K sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
	ip -n $T-sw link add k0 type veth peer name eth0 netns $K
	ip -n $T-sw link set k0 master lan0
	ip -n $T-sw link set k0 up
	innns $K ethtool -K eth0 tx off rx off >/dev/null 2>&1
	innns $T-sw ethtool -K k0 tx off rx off >/dev/null 2>&1
	ip -n $K link set eth0 up
	ip -n $K addr add 192.0.2.5/24 dev eth0
	cat >"$RUNDIR/ka.conf" <<KA
global_defs {
    router_id $K
}
vrrp_instance L4 {
    state BACKUP
    interface eth0
    virtual_router_id 10
    priority 50
    advert_int 1
    version 3
    use_vmac
    virtual_ipaddress {
        $VIP4
    }
}
KA
	KLOG="$RUNDIR/ka.log"
	ka_state() { grep -aE "\(L4\) Entering [A-Z]+ STATE" "$KLOG" | tail -1 | sed -E 's/.*Entering ([A-Z]+) STATE.*/\1/'; }
	ka_n() { grep -acE "\(L4\) Entering $1 STATE" "$KLOG"; }
	is "the owner sends the RFC form, which keepalived does not take" "$(vr_field "$S1" $A0 10 ipv4 checksum)" rfc
	capture $T-sw k0 "-Q in vrrp" "$RUNDIR/k0.pcap"; CAP=$_CAP_PID
	ip netns exec $K keepalived -n -l -D -f "$RUNDIR/ka.conf" -p "$RUNDIR/ka.pid" -r "$RUNDIR/ka-vrrp.pid" --vrrp >"$KLOG" 2>&1 &
	KPID=$!; _PIDS+=("$KPID")
	wait_for 8 vr_is "$S1" $A0 10 ipv4 checksum pseudo-header &&
		pass "keepalived did not hear the owner, said it was Master, and the owner took its checksum form ($WAIT_ELAPSED_MS ms after keepalived's start)" ||
		fail "the owner still sends the RFC form: keepalived never hears it"
	sleep 6   # longer than keepalived's Master Down Interval at priority 50, 3.8 s
	stopcap $CAP
	is "keepalived is Backup, and has been Master once" "$(ka_state)/$(ka_n MASTER)" BACKUP/1
	n=$(vdump "$RUNDIR/k0.pcap" | grep -c " advert .* 192.0.2.5 > ")
	between "advertisements keepalived sent in all (two Active Routers for that long)" "$n" 1 2
	all "$S1" a active && pass "the owner is Active, as ever" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
	all "$S2" b backup && pass "r2 is Backup" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
	innns $T-h ip neigh flush dev eth0
	expect_ping "host -> server through $VIP4" $T-h $SRV4
	kill -TERM "$KPID" 2>/dev/null; wait "$KPID" 2>/dev/null
fi

finish
