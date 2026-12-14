#!/usr/bin/env bash
# 503 - Two Teraplanes share a default gateway with VRRP.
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
# Each LAN is a bridge, each router has a port on both, and each router runs
# four virtual routers: VRID 10 and 20, IPv4 and IPv6.
#
# What it holds Teraplane to:
#   - a router alone starts as Backup, answers nothing for the virtual
#     addresses, and becomes Active after the Active Down Interval (3.22 s at
#     priority 200), not before; it then sends one gratuitous ARP and one
#     neighbor advertisement per address, from the virtual MAC;
#   - its advertisements are what RFC 9568 says, byte for byte where the lab
#     can see it: virtual MAC as the source, 224.0.0.18 and ff02::12, TTL and
#     hop limit 255, version 3, the checksum over the message for IPv4 and
#     with the pseudo-header for IPv6, the link-local address first, one a
#     second;
#   - a second router with a lower priority stays Backup and sends nothing
#     from the virtual MAC;
#   - hosts reach the other LAN through the virtual addresses, see the
#     virtual MACs as their gateway, and can ping the virtual addresses;
#   - a Backup router handed frames directly keeps out of it: no ARP or
#     neighbor advertisement for a virtual address, no answer to a ping, and
#     a frame sent to the virtual MAC is not forwarded. The same frames to its
#     own MAC and address are answered and forwarded: the lab can fail;
#   - stopped with SIGTERM, the Active Router says so (one advertisement at
#     priority 0 per virtual router) and the Backup takes over after its skew
#     time, 0.61 s; a ping every 20 ms loses about that much;
#   - started again it is Backup first, then preempts, and almost nothing is
#     lost on the way back;
#   - the contrast: killed with SIGKILL it says nothing, and the Backup takes
#     over only when its Active Down Interval runs out, about three seconds.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e503
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
# what a capture has to take for vrrpdump: `vrrp` alone is IPv4 only
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrport ${T}b0 $T-sw b0 lan0
vrport ${T}b1 $T-sw b1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 198.51.100.1 $SRV6/64 2001:db8:2::1
HMAC=$(innns $T-h cat /sys/class/net/eth0/address)
R2MAC=$(cat /sys/class/net/${T}b0/address)
conf() { # <file> <name> <port letter> <host part> <group settings>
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
        vrrp 20 { address 198.51.100.1; address 2001:db8:2::1; $5 }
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
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
# between <what> <value> <low> <high>
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}

section "one router alone: Backup first, Active when the Active Down Interval runs out"
capture $T-h eth0 "$VF" "$RUNDIR/h1.pcap"; CAP=$_CAP_PID
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
all "$S1" a backup && pass "r1 starts as Backup in all four virtual routers" || fail "r1 at start: $(rc "$S1" show vrrp 2>&1 | head -6)"
[ "$(vr_field "$S1" ${T}a0 10 ipv4 activeDownInterval)" = 3.21875 ] && pass "its Active Down Interval at priority 200 is 3.21875 s" ||
	fail "Active Down Interval is [$(vr_field "$S1" ${T}a0 10 ipv4 activeDownInterval)]"
if innns $T-h ping -c1 -W0.5 $VIP4 >/dev/null 2>&1; then fail "the virtual address answered while its only router was Backup"
else pass "the virtual address does not answer while its only router is Backup"; fi
innns $T-h ip neigh flush dev eth0
wait_for 10 all "$S1" a active
between "r1 is Active in all four, milliseconds after its start" "$(ms_since "$T0")" 3200 5500
sleep 0.3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/h1.pcap" >"$RUNDIR/h1.txt"
info "what the host saw from the virtual MACs:"; grep -E " ($VMAC4|$VMAC6) > " "$RUNDIR/h1.txt" | sed 's/^/      /'
grep -E " ($VMAC4|$VMAC6) > " "$RUNDIR/h1.txt" | head -1 | grep -q " advert " && pass "the first frame from a virtual MAC is an advertisement" || fail "the first frame from a virtual MAC is not an advertisement"
n=$(grep -cE "^[0-9.]+ arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/h1.txt")
[ "$n" = 1 ] && pass "one gratuitous ARP for $VIP4, from and naming the virtual MAC" || fail "$n gratuitous ARPs for $VIP4 in the expected form, want 1"
for a in $VLL6 $VIP6; do
	n=$(grep -cE "^[0-9.]+ na $VMAC6 > 33:33:00:00:00:01 vlan=- $a > ff02::1 hlim=255 target=$a flags=R-O tlla=$VMAC6$" "$RUNDIR/h1.txt")
	[ "$n" = 1 ] && pass "one unsolicited neighbor advertisement for $a (router, override, the virtual MAC)" || fail "$n neighbor advertisements for $a in the expected form, want 1"
done

section "a second router with a lower priority stays Backup"
capture $T-sw b0 "-Q in $VF" "$RUNDIR/b0in.pcap"; CAPB=$_CAP_PID
# r1's frames as they leave it, before the bridge: a bridge with br_netfilter
# loaded on the host trims an IPv4 frame to its IP length
capture $T-sw a0 "-Q in $VF" "$RUNDIR/a0in.pcap"; CAP=$_CAP_PID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
sleep 5.5   # longer than r2's Active Down Interval, 3.61 s
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
all "$S2" b backup && pass "r2 is Backup in all four after 5.5 s" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
all "$S1" a active && pass "r1 is still Active in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
LL1=$(vr_field "$S1" ${T}a0 10 ipv6 source)
[ "$(vr_field "$S2" ${T}b0 10 ipv4 active.address)/$(vr_field "$S2" ${T}b0 10 ipv4 active.priority)" = "192.0.2.2/200" ] &&
	pass "r2 names 192.0.2.2 at priority 200 as the Active Router" || fail "r2's Active Router for IPv4: [$(vr_field "$S2" ${T}b0 10 ipv4 active.address)/$(vr_field "$S2" ${T}b0 10 ipv4 active.priority)]"
[ -n "$LL1" ] && [ "$(vr_field "$S2" ${T}b0 10 ipv6 active.address)" = "$LL1" ] &&
	pass "and r1's link-local address, $LL1, for IPv6" || fail "r2's Active Router for IPv6: [$(vr_field "$S2" ${T}b0 10 ipv6 active.address)], r1's source is [$LL1]"
expect_show "show vrrp on r2 says the same in words" "$S2" "${T}b0 +10 +ipv4 +backup .* 192\.0\.2\.2 \(priority 200\) +192\.0\.2\.1" -- show vrrp
tx=0; for f in ipv4 ipv6; do tx=$((tx + $(vr_field "$S2" ${T}b0 10 $f counters.advertsTx) + $(vr_field "$S2" ${T}b1 20 $f counters.advertsTx))); done
[ "$tx" = 0 ] && pass "r2 counts no advertisement sent" || fail "r2 counts $tx advertisements sent"
n=$(vdump "$RUNDIR/b0in.pcap" | grep -cE " (advert|na) | gratuitous$")
[ "$n" = 0 ] && pass "nothing left r2 for the virtual router: no advertisement, gratuitous ARP or neighbor advertisement" ||
	{ fail "$n such frames left r2 while it was Backup"; vdump "$RUNDIR/b0in.pcap" | head -5; }
[ "$(vr_field "$S1" ${T}a0 10 ipv4 counters.becameActive)" = 1 ] && pass "r1 became Active once" || fail "r1 became Active $(vr_field "$S1" ${T}a0 10 ipv4 counters.becameActive) times"

section "the advertisements on the wire (RFC 9568)"
vdump "$RUNDIR/a0in.pcap" | grep " advert " >"$RUNDIR/h2.txt"
want4="advert $VMAC4 > 01:00:5e:00:00:12 vlan=- 192.0.2.2 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 csum=message len=60"
want6="advert $VMAC6 > 33:33:00:00:00:12 vlan=- $LL1 > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VLL6,$VIP6 csum=pseudo len=94"
n4=$(grep -cF "$want4" "$RUNDIR/h2.txt"); n6=$(grep -cF "$want6" "$RUNDIR/h2.txt"); nall=$(wc -l <"$RUNDIR/h2.txt")
info "IPv4: $want4"
info "IPv6: $want6"
between "IPv4 advertisements in 5.5 s, every field as above" "$n4" 5 6
between "IPv6 advertisements in 5.5 s, every field as above" "$n6" 5 6
[ "$nall" = $((n4 + n6)) ] && pass "and no advertisement of any other form" || { fail "$((nall - n4 - n6)) advertisements of another form"; grep -vF "$want4" "$RUNDIR/h2.txt" | grep -vF "$want6" | head -4; }
gaps=$(grep -F "$want4" "$RUNDIR/h2.txt" | awk 'NR > 1 { g = $1 - last; if (g < 0.9 || g > 1.1) bad++ } { last = $1 } END { print bad + 0 }')
[ "$gaps" = 0 ] && pass "one a second: every gap between 0.9 and 1.1 s" || fail "$gaps gaps outside 0.9 to 1.1 s"

section "hosts use the virtual router"
expect_ping "host -> server through 192.0.2.1" $T-h $SRV4
expect_ping6 "host -> server through 2001:db8:1::1" $T-h $SRV6
expect_ping "host -> the virtual address itself" $T-h $VIP4
expect_ping6 "host -> the IPv6 virtual address itself" $T-h $VIP6
expect_ping "server -> its virtual gateway" $T-s 198.51.100.1
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
innns $T-h ip -6 neigh show $VIP6 | grep -q "lladdr $VMAC6 router" && pass "and at $VMAC6 for IPv6, marked as a router" || fail "the host has $VIP6 at [$(innns $T-h ip -6 neigh show $VIP6)]"
[ "$(innns $T-s ip -4 neigh show 198.51.100.1 | awk '{print $5}')" = 00:00:5e:00:01:14 ] && pass "the server's gateway is at 00:00:5e:00:01:14 (VRID 20)" || fail "the server has its gateway at [$(innns $T-s ip -4 neigh show 198.51.100.1)]"

section "a Backup router keeps out of it (frames handed to r2 directly)"
# Sent on r2's own link, past the bridge, so only r2 receives them. Each three
# times: a router may drop the first packet to a neighbor it has yet to resolve.
capture $T-sw b0 "-Q in arp or icmp or icmp6" "$RUNDIR/b0e.pcap"; CAPB=$_CAP_PID
capture $T-s eth0 "udp and portrange 9503-9506" "$RUNDIR/s.pcap"; CAP=$_CAP_PID
D0=$(vr_drops "$S2")
innns $T-sw python3 - b0 "$HMAC" "$R2MAC" <<'PY'
import sys, time
from scapy.all import ARP, Ether, ICMP, IP, IPv6, UDP, ICMPv6EchoRequest, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, sendp
port, hmac, r2 = sys.argv[1:4]
h4, h6 = "192.0.2.10", "2001:db8:1::10"
vmac4, vmac6 = "00:00:5e:00:01:0a", "00:00:5e:00:02:0a"
def ns(tgt, last3):
    return (Ether(src=hmac, dst="33:33:ff:" + last3) / IPv6(src=h6, dst="ff02::1:ff" + last3.replace(":", "")[:2] + ":" + last3.replace(":", "")[2:], hlim=255) /
            ICMPv6ND_NS(tgt=tgt) / ICMPv6NDOptSrcLLAddr(lladdr=hmac))
frames = [
    # for the virtual router: a Backup answers and forwards none of these
    Ether(src=hmac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=hmac, psrc=h4, pdst="192.0.2.1"),
    ns("2001:db8:1::1", "00:00:01"),
    Ether(src=hmac, dst=vmac4) / IP(src=h4, dst="192.0.2.1") / ICMP(id=0x503, seq=1),
    Ether(src=hmac, dst=vmac6) / IPv6(src=h6, dst="2001:db8:1::1") / ICMPv6EchoRequest(id=0x503, seq=1),
    Ether(src=hmac, dst=vmac4) / IP(src=h4, dst="198.51.100.10") / UDP(sport=9503, dport=9503) / b"to the virtual MAC",
    Ether(src=hmac, dst=vmac6) / IPv6(src=h6, dst="2001:db8:2::10") / UDP(sport=9505, dport=9505) / b"to the virtual MAC",
    # for r2 itself: answered and forwarded
    Ether(src=hmac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=hmac, psrc=h4, pdst="192.0.2.3"),
    ns("2001:db8:1::3", "00:00:03"),
    Ether(src=hmac, dst=r2) / IP(src=h4, dst="192.0.2.3") / ICMP(id=0x503, seq=2),
    Ether(src=hmac, dst=r2) / IPv6(src=h6, dst="2001:db8:1::3") / ICMPv6EchoRequest(id=0x503, seq=2),
    Ether(src=hmac, dst=r2) / IP(src=h4, dst="198.51.100.10") / UDP(sport=9504, dport=9504) / b"to r2's own MAC",
    Ether(src=hmac, dst=r2) / IPv6(src=h6, dst="2001:db8:2::10") / UDP(sport=9506, dport=9506) / b"to r2's own MAC",
]
for _ in range(3):
    sendp(frames, iface=port, verbose=False)
    time.sleep(0.3)
PY
sleep 0.5
kill $CAP $CAPB 2>/dev/null; wait $CAP $CAPB 2>/dev/null
vdump "$RUNDIR/b0e.pcap" >"$RUNDIR/b0e.txt"
rd() { tcpdump -n -r "$1" "$2" 2>/dev/null | wc -l; }
none() { [ "$2" = 0 ] && pass "$1" || fail "$1 (saw $2)"; }
some() { [ "$2" -ge 1 ] && pass "$1 ($2 of 3)" || fail "$1 (saw none: the lab's frames did not reach r2)"; }
none "r2 does not answer ARP for $VIP4" "$(grep -c "op=reply sender=$VIP4," "$RUNDIR/b0e.txt")"
some "  it does for its own 192.0.2.3" "$(grep -c "op=reply sender=192.0.2.3,$R2MAC" "$RUNDIR/b0e.txt")"
none "r2 sends no neighbor advertisement for $VIP6" "$(grep -c " na .* target=$VIP6 " "$RUNDIR/b0e.txt")"
some "  it does for its own 2001:db8:1::3" "$(grep -c " na .* target=2001:db8:1::3 .*tlla=$R2MAC" "$RUNDIR/b0e.txt")"
none "r2 does not answer a ping to $VIP4 sent to the virtual MAC" "$(rd "$RUNDIR/b0e.pcap" "icmp[icmptype] == icmp-echoreply and src host $VIP4")"
some "  it does answer one to 192.0.2.3" "$(rd "$RUNDIR/b0e.pcap" "icmp[icmptype] == icmp-echoreply and src host 192.0.2.3")"
none "nor one to $VIP6" "$(rd "$RUNDIR/b0e.pcap" "icmp6 and ip6[40] == 129 and src host $VIP6")"
some "  it does answer one to 2001:db8:1::3" "$(rd "$RUNDIR/b0e.pcap" "icmp6 and ip6[40] == 129 and src host 2001:db8:1::3")"
none "r2 does not forward an IPv4 packet sent to the virtual MAC" "$(rd "$RUNDIR/s.pcap" "udp port 9503")"
some "  it forwards the same packet sent to its own MAC" "$(rd "$RUNDIR/s.pcap" "udp port 9504")"
none "r2 does not forward an IPv6 packet sent to the virtual MAC" "$(rd "$RUNDIR/s.pcap" "udp port 9505")"
some "  it forwards the same packet sent to its own MAC" "$(rd "$RUNDIR/s.pcap" "udp port 9506")"
n=$(($(vr_drops "$S2") - D0))
[ "$n" = 12 ] && pass "r2 counts what it dropped: vrrp-not-active +12, the four frames to a virtual MAC, three times" || fail "vrrp-not-active rose by $n, want 12"
all "$S2" b backup && all "$S1" a active && pass "and none of it changed who is Active" || fail "the states moved"

section "the Active Router stops (SIGTERM): it says so, and the Backup takes over after its skew time"
expect_ping "host -> server before" $T-h $SRV4
capture $T-h eth0 "$VF" "$RUNDIR/h3.pcap"; CAP=$_CAP_PID
pingloss $T-h $SRV4 4 "$RUNDIR/ping.term"
pingloss $T-h $SRV6 4 "$RUNDIR/ping6.term"
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all four, milliseconds after the signal (its skew time is 609)" "$(ms_since "$T0")" 600 1600
lost_pings "$RUNDIR/ping.term"
between "pings lost of one every 20 ms (0.61 s is 30)" "$LOST" 20 80
lost_pings "$RUNDIR/ping6.term"
between "and over IPv6" "$LOST" 20 80
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/h3.pcap" >"$RUNDIR/h3.txt"
n=$(grep -c " advert .* 192.0.2.2 > .* prio=0 " "$RUNDIR/h3.txt")
[ "$n" = 1 ] && pass "r1 sent one IPv4 advertisement at priority 0" || fail "r1 sent $n IPv4 advertisements at priority 0, want 1"
n=$(grep -c " advert .* $LL1 > .* prio=0 " "$RUNDIR/h3.txt")
[ "$n" = 1 ] && pass "and one for IPv6" || fail "r1 sent $n IPv6 advertisements at priority 0, want 1"
awk '/ 192.0.2.2 > .* prio=0 /{z = NR} / 192.0.2.2 > /{last = NR} END { exit !(z && z == last) }' "$RUNDIR/h3.txt" && pass "it is the last thing r1 sent for the IPv4 virtual router" || fail "r1 sent something after its priority 0 advertisement"
grep -q " advert $VMAC4 > .* 192.0.2.3 > 224.0.0.18 .* prio=100 " "$RUNDIR/h3.txt" && pass "r2 advertises from the same virtual MAC, at priority 100" || fail "no advertisement from r2"
n=$(awk '/prio=0 /{z = 1} z && / arp .* gratuitous$/{n++} END { print n + 0 }' "$RUNDIR/h3.txt")
[ "$n" = 1 ] && pass "r2 sent its gratuitous ARP for $VIP4" || fail "$n gratuitous ARPs after the takeover, want 1"
[ "$(vr_field "$S2" ${T}b0 10 ipv4 counters.priorityZeroRx)" = 1 ] && pass "r2 counts one priority 0 advertisement received" || fail "r2 counts [$(vr_field "$S2" ${T}b0 10 ipv4 counters.priorityZeroRx)] priority 0 advertisements"
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is still at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6

section "r1 starts again: Backup first, then it preempts"
pingloss $T-h $SRV4 7 "$RUNDIR/ping.back"
pingloss $T-h $SRV6 7 "$RUNDIR/ping6.back"
rm -f "$S1"
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
all "$S1" a backup && pass "r1 starts as Backup" || fail "r1 at start: $(rc "$S1" show vrrp 2>&1 | head -6)"
all "$S2" b active && pass "r2 is still Active" || fail "r2 gave way before r1 asked"
wait_for 10 all "$S1" a active
between "r1 is Active again, milliseconds after its start" "$(ms_since "$T0")" 3200 5500
expect_eventually "r2 is Backup again" 3 all "$S2" b backup
# Not a second's worth: the router that gives way must not answer the new
# Active Router's gratuitous ARP, or the switch moves the virtual MAC back to
# it until the next advertisement.
lost_pings "$RUNDIR/ping.back"
between "pings lost over the restart and the preemption" "$LOST" 0 10
lost_pings "$RUNDIR/ping6.back"
between "and over IPv6" "$LOST" 0 10
[ "$(vr_field "$S2" ${T}b0 10 ipv4 counters.becameActive)" = 1 ] && pass "r2 became Active once in all this" || fail "r2 became Active $(vr_field "$S2" ${T}b0 10 ipv4 counters.becameActive) times"

section "the contrast: killed with SIGKILL it says nothing, and the Backup waits out its Active Down Interval"
capture $T-h eth0 "$VF" "$RUNDIR/h4.pcap"; CAP=$_CAP_PID
pingloss $T-h $SRV4 6 "$RUNDIR/ping.kill"
sleep 1
T0=$(date +%s%N)
{ kill -KILL "$P1"; wait "$P1"; } 2>/dev/null
wait_for 8 all "$S2" b active
between "r2 is Active in all four, milliseconds after the kill (3.61 s after the last advertisement)" "$(ms_since "$T0")" 2600 4200
lost_pings "$RUNDIR/ping.kill"
between "pings lost of one every 20 ms" "$LOST" 125 215
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
n=$(vdump "$RUNDIR/h4.pcap" | grep -c " prio=0 ")
[ "$n" = 0 ] && pass "no advertisement at priority 0 this time" || fail "$n advertisements at priority 0 from a killed router"
[ "$(vr_field "$S2" ${T}b0 10 ipv4 counters.priorityZeroRx)" = 1 ] && pass "r2 still counts the one from the first stop" || fail "r2 counts [$(vr_field "$S2" ${T}b0 10 ipv4 counters.priorityZeroRx)]"
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6

finish
