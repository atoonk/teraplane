#!/usr/bin/env bash
# 509 - VRRP on interfaces that have a Linux twin (`linux-cp on`).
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
# Lab 503's pair, with `linux-cp on` on all four ports. Each router runs in a
# namespace of its own, so its twins (lcp-<port>) and the kernel behind them
# are that router's alone, the way they are on a box.
#
# With a twin, two things answer for a router: the kernel for the router's
# own addresses, and the dataplane for the virtual ones. What the lab holds
# Teraplane to:
#   - the twins hold the router's own addresses and never a virtual one, on
#     the Active Router and on the Backup;
#   - advertisements are the dataplane's: the Backup hears them and none is
#     handed to a twin;
#   - every address has one answer, from the right MAC: the virtual addresses
#     from the virtual MAC by the Active Router's dataplane, each router's
#     own from its interface MAC by its kernel. The Backup answers nothing
#     for a virtual address. One request, one reply: the dataplane and the
#     kernel never both answer;
#   - the kernel behind a twin reaches the LAN in both states, from the
#     interface MAC and never from the virtual one, and a service on it is
#     reachable at the router's own address. The virtual address answers a
#     ping and nothing else;
#   - a host whose gateway is the virtual router reaches the Active Router's
#     address on the other side, ping and service. Those frames come in for
#     the virtual MAC, and the twin's kernel would drop them as another
#     station's if the dataplane handed them over as they came;
#   - a failover and the way back are what they are without a twin: the
#     Backup takes over after its skew time when the Active Router stops,
#     and a returning router preempts without loss.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e509
R1=$T-r1; R2=$T-r2
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
HOST4=192.0.2.10 HOST6=2001:db8:1::10
# the lab's own prober on the LAN: an address and a MAC no kernel uses, so
# what is counted are the answers to the lab's requests and nothing else
PIP4=192.0.2.77 PIP6=2001:db8:1::77 PMAC=02:00:00:00:05:09
VF="vrrp or (ip6 proto 112) or arp or icmp6"
PORT=5509

# rport <router ns> <port> <switch port> <bridge> : a router's link into a
# LAN. The port's own kernel side is kept quiet (no ARP, no IPv6, no IPv4 for
# an address it does not hold): the kernel speaks through the twin.
rport() {
	vlink "$2" $T-sw "$3"
	ip -n $T-sw link set "$3" master "$4"
	ip link set "$2" netns "$1"
	ip -n "$1" link set "$2" arp off
	ip -n "$1" link set "$2" up
	innns "$1" sysctl -qw "net.ipv4.conf.$2.forwarding=0" "net.ipv4.conf.$2.rp_filter=1" "net.ipv6.conf.$2.disable_ipv6=1"
}
# startr <router ns> <conf> <socket> <port> : the daemon inside the router's
# namespace. Sets LASTPID.
startr() {
	LASTLOG="$3.log"
	rm -f "$3"
	ip netns exec "$1" "$TERAPLANE" -config "$2" -socket "$3" -state-dir "" -log-level info >"$LASTLOG" 2>&1 &
	LASTPID=$!; _PIDS+=("$LASTPID")
	wait_for 8 test -S "$3" || { echo "FATAL: teraplane did not start"; sed 's/^/    /' "$LASTLOG"; return 1; }
	wait_for 8 ip -n "$1" link show "lcp-$4" || { echo "FATAL: no twin for $4"; sed 's/^/    /' "$LASTLOG"; return 1; }
}

section "Topology"
vrswitch $T-sw lan0 lan1
nsadd $R1; nsadd $R2
rport $R1 ${T}a0 a0 lan0
rport $R1 ${T}a1 a1 lan1
rport $R2 ${T}b0 b0 lan0
rport $R2 ${T}b1 b1 lan1
vrhost $T-h $T-sw h0 lan0 $HOST4/24 $VIP4 $HOST6/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 198.51.100.1 $SRV6/64 2001:db8:2::1
R1MAC=$(innns $R1 cat /sys/class/net/${T}a0/address)
R2MAC=$(innns $R2 cat /sys/class/net/${T}b0/address)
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
        linux-cp on;
        vrrp 10 { address $VIP4; address $VIP6; $5 }
    }
    ${T}${3}1 {
        driver afpacket;
        address 198.51.100.$4/24;
        address 2001:db8:2::$4/64;
        linux-cp on;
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
all() {
	vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3" &&
		vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"
}
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
ctr() { rc "$1" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v c="$2" '$1 == "drop" && $2 == c { n = $3 } END { print n + 0 }'; }
# twin_addrs <what> <router ns> <port letter> <host part> : the twins hold
# the router's own addresses, and nothing in its kernel holds a virtual one.
twin_addrs() {
	local a0 a1 virt
	a0=$(ip -n "$2" -o addr show dev lcp-${T}${3}0 | awk '{print $4}' | grep -v '^fe80' | sort | tr '\n' ' ')
	a1=$(ip -n "$2" -o addr show dev lcp-${T}${3}1 | awk '{print $4}' | grep -v '^fe80' | sort | tr '\n' ' ')
	is "$1: the twins hold its own addresses" "$a0/ $a1" "192.0.2.$4/24 2001:db8:1::$4/64 / 198.51.100.$4/24 2001:db8:2::$4/64 "
	virt=$(ip -n "$2" -o addr show | awk '{print $4}' | grep -cE "^(192\.0\.2\.1|198\.51\.100\.1|2001:db8:1::1|2001:db8:2::1|fe80::200:5eff:fe00:2(0a|14))/")
	is "$1: and nothing in its kernel holds a virtual address" "$virt" 0
	is "$1: the LAN twin has the port's MAC" "$(innns "$2" cat /sys/class/net/lcp-${T}${3}0/address)" "$(innns "$2" cat /sys/class/net/${T}${3}0/address)"
}
# dups <ns> <ping args> : duplicate replies to 20 pings; "lost" when a reply
# is missing, so that "no duplicates" is never read off a dead path.
dups() {
	local out; out=$(innns "$1" ping -n -c 20 -i 0.02 -W1 "${@:2}" 2>&1 | grep transmitted)
	case $out in *" 20 received"*) ;; *) echo "lost"; return ;; esac
	case $out in *duplicates*) echo "$out" | sed 's/.*+\([0-9]*\) duplicates.*/\1/' ;; *) echo 0 ;; esac
}
once() { # <what> <ns> <ping args>
	local d; d=$(dups "${@:2}")
	[ "$d" = 0 ] && pass "$1: 20 of 20, each answered once" || fail "$1: $d"
}
# probe : three ARP requests and three neighbor solicitations for each
# address on the LAN, from the lab's prober on the host's link. Both routers
# receive every one of them.
probe() {
	innns $T-h python3 - "$PMAC" "$PIP4" "$PIP6" <<'PY'
import sys, time
from scapy.all import ARP, Ether, IPv6, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr, sendp
pmac, p4, p6 = sys.argv[1:4]
def ns(tgt, tail):
    h = "%06x" % tail
    return (Ether(src=pmac, dst="33:33:ff:%s:%s:%s" % (h[0:2], h[2:4], h[4:6])) /
            IPv6(src=p6, dst="ff02::1:ff%s:%s" % (h[0:2], h[2:6]), hlim=255) /
            ICMPv6ND_NS(tgt=tgt) / ICMPv6NDOptSrcLLAddr(lladdr=pmac))
frames = [Ether(src=pmac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, hwsrc=pmac, psrc=p4, pdst="192.0.2.%d" % n) for n in (1, 2, 3)]
frames += [ns("2001:db8:1::1", 1), ns("2001:db8:1::2", 2), ns("2001:db8:1::3", 3), ns("fe80::200:5eff:fe00:20a", 0x00020a)]
for _ in range(3):
    sendp(frames, iface="eth0", verbose=False)
    time.sleep(0.3)
PY
}
# arps <txt> <address> <mac> : ARP replies to the prober for that address, from
# that MAC as Ethernet source and as sender. nas: the neighbor advertisements.
arps() { grep -c " arp $3 > $PMAC .* op=reply sender=$2,$3 target=$PIP4,$PMAC" "$1"; }
nas() { grep -c " na $3 > $PMAC .* > $PIP6 .* target=$2 .*tlla=$3\$" "$1"; }
# any answer at all to the prober for an address, whatever the MAC
anyarp() { grep -c " arp .* op=reply sender=$2,.* target=$PIP4," "$1"; }
anyna() { grep -c " na .* > $PIP6 .* target=$2 " "$1"; }
# answers <tag> <active port> <active MAC> <own host part> [<other port> <other MAC> <other host part>]
# : who answered the prober. The Active Router's port answers for the virtual
# addresses from the virtual MAC and for its own from its own MAC, three
# times each, never more; the other port only for its own.
answers() {
	local tag="$1" ap="$2" am="$3" ah="$4" op="${5:-}" om="${6:-}" oh="${7:-}" f
	f="$RUNDIR/$tag.$ap.txt"
	is "$ap answers ARP for $VIP4 from $VMAC4, once a request" "$(arps "$f" $VIP4 $VMAC4)/$(anyarp "$f" $VIP4)" "3/3"
	is "$ap answers for $VIP6 from $VMAC6, once a solicitation" "$(nas "$f" $VIP6 $VMAC6)/$(anyna "$f" $VIP6)" "3/3"
	is "  and for the virtual link-local address" "$(nas "$f" $VLL6 $VMAC6)/$(anyna "$f" $VLL6)" "3/3"
	is "its kernel answers ARP for 192.0.2.$ah from $am, once a request" "$(arps "$f" 192.0.2.$ah $am)/$(anyarp "$f" 192.0.2.$ah)" "3/3"
	is "  and for 2001:db8:1::$ah" "$(nas "$f" 2001:db8:1::$ah $am)/$(anyna "$f" 2001:db8:1::$ah)" "3/3"
	[ -n "$op" ] || return 0
	f="$RUNDIR/$tag.$op.txt"
	is "the Backup ($op) answers nothing for a virtual address" "$(anyarp "$f" $VIP4)/$(anyna "$f" $VIP6)/$(anyna "$f" $VLL6)" "0/0/0"
	is "  its kernel does answer for 192.0.2.$oh and 2001:db8:1::$oh, from $om, once" \
		"$(arps "$f" 192.0.2.$oh $om)/$(anyarp "$f" 192.0.2.$oh)/$(nas "$f" 2001:db8:1::$oh $om)/$(anyna "$f" 2001:db8:1::$oh)" "3/3/3/3"
	is "  and neither answers for the other's address" "$(anyarp "$RUNDIR/$tag.$ap.txt" 192.0.2.$oh)/$(anyarp "$f" 192.0.2.$ah)" "0/0"
}
# listen <ns> : a service on the router's kernel, TCP port $PORT, both families
listen() {
	innns "$1" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
s.bind(("::", int(sys.argv[1]))); s.listen(8)
while True:
    c, _ = s.accept(); c.close()
' $PORT &
	_PIDS+=($!)
}
tcp() { tcp_connect $T-h "$1" $PORT; }

section "two routers with twins: r1 Active, r2 Backup"
startr $R1 "$RUNDIR/r1.conf" "$S1" ${T}a1 || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
wait_for 10 all "$S1" a active && pass "r1 is Active in all four virtual routers" || { fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"; finish; exit 1; }
capture $R1 lcp-${T}a0 "vrrp or (ip6 proto 112) or arp" "$RUNDIR/tw1.pcap"; CT1=$_CAP_PID
startr $R2 "$RUNDIR/r2.conf" "$S2" ${T}b1 || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
capture $R2 lcp-${T}b0 "vrrp or (ip6 proto 112) or arp" "$RUNDIR/tw2.pcap"; CT2=$_CAP_PID
RX0=$(( $(vr_field "$S2" ${T}b0 10 ipv4 counters.advertsRx) + 0 )); RX60=$(( $(vr_field "$S2" ${T}b0 10 ipv6 counters.advertsRx) + 0 ))
sleep 4.5   # longer than r2's Active Down Interval, 3.61 s
all "$S2" b backup && pass "r2 is Backup in all four after 4.5 s" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
all "$S1" a active && pass "r1 is still Active" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
between "r2 heard r1's IPv4 advertisements in that time" $(( $(vr_field "$S2" ${T}b0 10 ipv4 counters.advertsRx) - RX0 )) 3 6
between "and its IPv6 ones" $(( $(vr_field "$S2" ${T}b0 10 ipv6 counters.advertsRx) - RX60 )) 3 6
is "r2 names r1 as the Active Router" "$(vr_field "$S2" ${T}b0 10 ipv4 active.address)/$(vr_field "$S2" ${T}b0 10 ipv4 active.priority)" "192.0.2.2/200"
twin_addrs "r1 (Active)" $R1 a 2
twin_addrs "r2 (Backup)" $R2 b 3

section "advertisements are the dataplane's, not the kernel's"
# So that the captures on the twins have something to see: the host asks for
# each router's own address, and those requests do go to the twins.
innns $T-h ip neigh flush dev eth0
innns $T-h ping -n -c2 -W1 192.0.2.2 >/dev/null 2>&1; innns $T-h ping -n -c2 -W1 192.0.2.3 >/dev/null 2>&1
sleep 0.3
kill $CT1 $CT2 2>/dev/null; wait $CT1 $CT2 2>/dev/null
rd() { tcpdump -n -r "$1" "$2" 2>/dev/null | wc -l; }
for r in 1 2; do
	n=$(rd "$RUNDIR/tw$r.pcap" "arp")
	[ "$n" -ge 1 ] && pass "r$r's twin was handed ARP for the router's own address ($n frames: the capture sees the twin)" || fail "r$r's twin saw no ARP: the capture cannot see what the twin is handed"
	n=$(rd "$RUNDIR/tw$r.pcap" "vrrp or (ip6 proto 112)")
	[ "$n" = 0 ] && pass "  and no advertisement, in either direction" || fail "r$r's twin saw $n advertisements"
done

section "one answer for every address, from the right MAC"
capture $T-sw a0 "-Q in arp or icmp6" "$RUNDIR/who1.a0.pcap"; CA=$_CAP_PID
capture $T-sw b0 "-Q in arp or icmp6" "$RUNDIR/who1.b0.pcap"; CB=$_CAP_PID
probe
sleep 0.5
kill $CA $CB 2>/dev/null; wait $CA $CB 2>/dev/null
vdump "$RUNDIR/who1.a0.pcap" >"$RUNDIR/who1.a0.txt"; vdump "$RUNDIR/who1.b0.pcap" >"$RUNDIR/who1.b0.txt"
answers who1 a0 $R1MAC 2 b0 $R2MAC 3

section "hosts use the virtual router and reach each router's own address"
innns $T-h ip neigh flush dev eth0
expect_ping "host -> server through $VIP4" $T-h $SRV4
expect_ping6 "host -> server through $VIP6" $T-h $SRV6
once "host -> server" $T-h $SRV4
once "host -> server, IPv6" $T-h -6 $SRV6
once "host -> the virtual address (the dataplane's answer)" $T-h $VIP4
once "host -> the IPv6 virtual address" $T-h -6 $VIP6
once "host -> the virtual link-local address" $T-h -6 $VLL6%eth0
once "host -> r1's own address (its kernel's answer)" $T-h 192.0.2.2
once "host -> r1's own IPv6 address" $T-h -6 2001:db8:1::2
once "host -> r2's own address (a Backup's kernel answers as any router's)" $T-h 192.0.2.3
once "host -> r2's own IPv6 address" $T-h -6 2001:db8:1::3
once "server -> its virtual gateway" $T-s 198.51.100.1
# The host's packets for the Active Router's address on the other side come
# in for the virtual MAC, which is not the twin's: the kernel takes them only
# because the dataplane hands them over addressed to the twin.
once "host -> r1's address on the server side, through the virtual router" $T-h 198.51.100.2
once "host -> r1's IPv6 address on the server side" $T-h -6 2001:db8:2::2
nb() { innns $T-h ip neigh show "$1" | awk '{print $5}'; }
is "the host has its gateway at the virtual MACs" "$(nb $VIP4)/$(nb $VIP6)" "$VMAC4/$VMAC6"
is "and each router's own address at that router's MAC" "$(nb 192.0.2.2)/$(nb 2001:db8:1::2)/$(nb 192.0.2.3)/$(nb 2001:db8:1::3)" "$R1MAC/$R1MAC/$R2MAC/$R2MAC"

section "the kernel behind the twins"
listen $R1; listen $R2
capture $T-sw a0 "-Q in icmp or icmp6 or arp" "$RUNDIR/k.a0.pcap"; CA=$_CAP_PID
capture $T-sw b0 "-Q in icmp or icmp6 or arp" "$RUNDIR/k.b0.pcap"; CB=$_CAP_PID
once "r1's kernel (the Active Router's) -> host" $R1 $HOST4
once "r1's kernel -> host, IPv6" $R1 -6 $HOST6
once "r2's kernel (the Backup's) -> host" $R2 $HOST4
once "r2's kernel -> host, IPv6" $R2 -6 $HOST6
once "r2's kernel -> the virtual address, as any host on the LAN" $R2 $VIP4
once "r2's kernel -> the IPv6 virtual address" $R2 -6 $VIP6
once "r2's kernel -> r1's own address" $R2 192.0.2.2
is "r2's kernel has the virtual addresses at the virtual MACs" "$(ip -n $R2 neigh show $VIP4 | awk '{print $5}')/$(ip -n $R2 neigh show $VIP6 | awk '{print $5}')" "$VMAC4/$VMAC6"
sleep 0.3
kill $CA $CB 2>/dev/null; wait $CA $CB 2>/dev/null
n=$(rd "$RUNDIR/k.a0.pcap" "ether src $R1MAC and src host 192.0.2.2 and icmp[icmptype] == icmp-echo")
[ "$n" -ge 20 ] && pass "what r1's kernel sends leaves from r1's own MAC ($n echo requests)" || fail "$n echo requests from 192.0.2.2 with r1's MAC as the source, want 20 or more"
n=$(rd "$RUNDIR/k.a0.pcap" "(ether src $VMAC4 or ether src $VMAC6) and (src host 192.0.2.2 or src host 2001:db8:1::2)")
[ "$n" = 0 ] && pass "  and never from a virtual MAC, Active as it is" || fail "$n frames from r1's own address left from a virtual MAC"
n=$(rd "$RUNDIR/k.a0.pcap" "src host $VIP4 and dst host 192.0.2.3 and icmp[icmptype] == icmp-echoreply")
[ "$n" -ge 20 ] && pass "it was r1 that answered r2's kernel for the virtual address ($n echo replies)" || fail "$n echo replies from $VIP4 to 192.0.2.3 out of r1, want 20 or more"
expect_ok "a service on r1's kernel is reachable at r1's own address" tcp 192.0.2.2
expect_ok "  and at its IPv6 address" tcp 2001:db8:1::2
expect_ok "  and at its address on the server side, through the virtual router" tcp 198.51.100.2
expect_ok "  and at that side's IPv6 address" tcp 2001:db8:2::2
expect_ok "a service on r2's kernel at r2's own address" tcp 192.0.2.3
expect_ok "  and at its IPv6 address" tcp 2001:db8:1::3
D0=$(ctr "$S1" vrrp-address)
expect_fail "the virtual address is no service address: TCP to $VIP4 gets no answer" tcp $VIP4
expect_fail "  nor to $VIP6" tcp $VIP6
n=$(( $(ctr "$S1" vrrp-address) - D0 ))
[ "$n" -ge 4 ] && pass "r1 counts those as vrrp-address drops (+$n: both families, each SYN and its retry)" || fail "vrrp-address rose by $n on r1, want 4 or more"
# The Active Router's own kernel asking for the virtual address: the request
# leaves through the twin and nothing on the LAN answers it, the dataplane
# that holds the address being the one that sent it. Reported, not required.
if innns $R1 ping -n -c2 -W1 $VIP4 >/dev/null 2>&1; then info "r1's own kernel reaches $VIP4"; else info "r1's own kernel does not reach $VIP4 (the address is the dataplane's)"; fi

section "the Active Router stops (SIGTERM): the Backup takes over after its skew time"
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
is "r1 sent one IPv4 advertisement at priority 0" "$n" 1
n=$(awk '/prio=0 /{z = 1} z && / arp .* gratuitous$/{n++} END { print n + 0 }' "$RUNDIR/h3.txt")
is "r2 sent its gratuitous ARP for $VIP4" "$n" 1
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
wait_for 5 bash -c "! ip -n $R1 link show lcp-${T}a0 >/dev/null 2>&1" && pass "and its twins are gone with it" || fail "r1's twin outlived it"
twin_addrs "r2 (Active now)" $R2 b 3
capture $T-sw b0 "-Q in arp or icmp6" "$RUNDIR/who2.b0.pcap"; CB=$_CAP_PID
probe
sleep 0.5
kill $CB 2>/dev/null; wait $CB 2>/dev/null
vdump "$RUNDIR/who2.b0.pcap" >"$RUNDIR/who2.b0.txt"
answers who2 b0 $R2MAC 3
is "the host's gateway is still at the virtual MACs" "$(nb $VIP4)/$(nb $VIP6)" "$VMAC4/$VMAC6"
once "host -> server through r2" $T-h $SRV4
once "host -> server through r2, IPv6" $T-h -6 $SRV6
once "host -> the virtual address, r2's dataplane now" $T-h $VIP4
once "host -> r2's own address, its kernel as before" $T-h 192.0.2.3
once "r2's kernel -> host, Active as it is" $R2 $HOST4
once "r2's kernel -> host, IPv6" $R2 -6 $HOST6
expect_ok "the service on r2's kernel is still at r2's own address" tcp 192.0.2.3
expect_fail "and not at the virtual address" tcp $VIP4

section "r1 starts again: Backup first, then it preempts"
pingloss $T-h $SRV4 7 "$RUNDIR/ping.back"
pingloss $T-h $SRV6 7 "$RUNDIR/ping6.back"
T0=$(date +%s%N)
startr $R1 "$RUNDIR/r1.conf" "$S1" ${T}a1 || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
all "$S1" a backup && pass "r1 starts as Backup" || fail "r1 at start: $(rc "$S1" show vrrp 2>&1 | head -6)"
all "$S2" b active && pass "r2 is still Active" || fail "r2 gave way before r1 asked"
wait_for 10 all "$S1" a active
between "r1 is Active again, milliseconds after its start" "$(ms_since "$T0")" 3200 5500
expect_eventually "r2 is Backup again" 3 all "$S2" b backup
lost_pings "$RUNDIR/ping.back"
between "pings lost over the restart and the preemption" "$LOST" 0 10
lost_pings "$RUNDIR/ping6.back"
between "and over IPv6" "$LOST" 0 10
twin_addrs "r1 (back, Active)" $R1 a 2
once "host -> r1's own address, its new twin" $T-h 192.0.2.2
once "r1's kernel -> host" $R1 $HOST4
once "host -> the virtual address" $T-h $VIP4
expect_ok "the service on r1's kernel is reachable again at r1's own address" tcp 192.0.2.2

finish
