#!/usr/bin/env bash
# 511 - the VRRP address owner on interfaces that have a Linux twin.
#
#                 host 192.0.2.10, 2001:db8:1::10
#                   |   default gateway 192.0.2.1 and 2001:db8:1::1
#            ---------------- LAN (VRID 10)
#             |            |
#        r1 .1 (owner)   r2 .3 (100)
#             |            |
#            ---------------- uplink LAN (VRID 20, 198.51.100.1 and 2001:db8:2::1)
#                   |
#                 server 198.51.100.10, 2001:db8:2::10
#
# Lab 510's owner with lab 509's twins: r1 has the virtual addresses as its
# own interface addresses, `linux-cp on` on every port, and each router in a
# namespace of its own.
#
# An owner's addresses are its kernel's: the twin holds them and a service
# on the router listens on them. Hosts are told the virtual MAC for them,
# which is not the twin's MAC, and a kernel drops a unicast frame for a MAC
# that is not its own. What the lab holds Teraplane to:
#   - the owner's twins hold the owned addresses, and the Backup's twins hold
#     none of them;
#   - the dataplane answers ARP and neighbor solicitations for the owned
#     addresses, from the virtual MAC, once;
#   - a host that holds the virtual MAC for an owned address reaches the
#     owner's kernel at it: ping, the link-local address, and a TCP service.
#     So does a host that holds the interface MAC, which it learns when the
#     owner's kernel asks for it;
#   - when the owner stops, the Backup's gratuitous ARP moves a host that
#     held the owner's interface MAC, and the address is no service address
#     on a router that merely holds it;
#   - the owner takes its addresses back the moment it starts.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e511
R1=$T-r1; R2=$T-r2
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1 OLL=fe80::1
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
HOST4=192.0.2.10 HOST6=2001:db8:1::10
PORT=5511

# rport, startr: as in lab 509.
rport() {
	vlink "$2" $T-sw "$3"
	ip -n $T-sw link set "$3" master "$4"
	ip link set "$2" netns "$1"
	ip -n "$1" link set "$2" arp off
	ip -n "$1" link set "$2" up
	innns "$1" sysctl -qw "net.ipv4.conf.$2.forwarding=0" "net.ipv4.conf.$2.rp_filter=1" "net.ipv6.conf.$2.disable_ipv6=1"
}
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
conf() { # <file> <name> <port letter> <LAN addresses> <uplink addresses>
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 {
        driver afpacket;
        $4
        linux-cp on;
        vrrp 10 { address $VIP4; address $VIP6; address $OLL; }
    }
    ${T}${3}1 {
        driver afpacket;
        $5
        linux-cp on;
        vrrp 20 { address 198.51.100.1; address 2001:db8:2::1; address $OLL; }
    }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/r1.conf" r1 a "address $VIP4/24; address $VIP6/64; address $OLL/64;" "address 198.51.100.1/24; address 2001:db8:2::1/64; address $OLL/64;"
conf "$RUNDIR/r2.conf" r2 b "address 192.0.2.3/24; address 2001:db8:1::3/64;" "address 198.51.100.3/24; address 2001:db8:2::3/64;"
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
# dups, once: as in lab 509. "lost" when a reply is missing, so that "no
# duplicates" is never read off a dead path.
dups() {
	local out; out=$(innns "$1" ping -n -c 20 -i 0.02 -W1 "${@:2}" 2>&1 | grep transmitted)
	case $out in *" 20 received"*) ;; *) echo "lost"; return ;; esac
	case $out in *duplicates*) echo "$out" | sed 's/.*+\([0-9]*\) duplicates.*/\1/' ;; *) echo 0 ;; esac
}
once() { # <what> <ns> <ping args>
	local d; d=$(dups "${@:2}")
	[ "$d" = 0 ] && pass "$1: 20 of 20, each answered once" || fail "$1: $d"
}
# twin <ns> <twin> : the addresses on a twin, without the one the kernel
# derives from the MAC
twin() { ip -n "$1" -o addr show dev "$2" | awk '{print $4}' | grep -v '^fe80::[0-9a-f]*:[0-9a-f]*ff:fe' | sort | tr '\n' ' '; }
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
nb() { innns $T-h ip neigh show "$1" dev eth0 | awk '{print $3}'; }
# hold <mac4> <mac6> : the host holds these MACs for the owned addresses and
# keeps them, whatever it hears. unhold: it learns them again by asking.
hold() {
	innns $T-h ip neigh replace $VIP4 dev eth0 lladdr "$1" nud permanent
	innns $T-h ip -6 neigh replace $VIP6 dev eth0 lladdr "$2" nud permanent
	innns $T-h ip -6 neigh replace $OLL dev eth0 lladdr "$2" nud permanent
}
unhold() {
	innns $T-h ip neigh del $VIP4 dev eth0 2>/dev/null
	innns $T-h ip -6 neigh del $VIP6 dev eth0 2>/dev/null
	innns $T-h ip -6 neigh del $OLL dev eth0 2>/dev/null
}

section "the owner and a Backup, both with twins"
startr $R1 "$RUNDIR/r1.conf" "$S1" ${T}a1 || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
wait_for 5 all "$S1" a active && pass "r1, the owner, is Active in all four virtual routers" || { fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"; finish; exit 1; }
is "at priority 255" "$(vr_field "$S1" ${T}a0 10 ipv4 priority)/$(vr_field "$S1" ${T}a0 10 ipv6 priority)" "255/255"
startr $R2 "$RUNDIR/r2.conf" "$S2" ${T}b1 || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
sleep 4.5   # longer than r2's Active Down Interval, 3.61 s
all "$S2" b backup && pass "r2 is Backup in all four after 4.5 s" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
all "$S1" a active && pass "r1 is still Active" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
is "the owner's LAN twin holds the owned addresses" "$(twin $R1 lcp-${T}a0)" "$VIP4/24 $VIP6/64 $OLL/64 "
is "  and its uplink twin those of the uplink" "$(twin $R1 lcp-${T}a1)" "198.51.100.1/24 2001:db8:2::1/64 $OLL/64 "
is "the Backup's twins hold its own addresses and none of the owner's" "$(twin $R2 lcp-${T}b0)/ $(twin $R2 lcp-${T}b1)" "192.0.2.3/24 2001:db8:1::3/64 / 198.51.100.3/24 2001:db8:2::3/64 "
listen $R1; listen $R2
sleep 0.3

section "the answer to a host's question is the virtual MAC, once"
unhold
capture $T-h eth0 "arp or icmp6" "$RUNDIR/q.pcap"; CAP=$_CAP_PID
innns $T-h ping -n -c 1 -W 1 $VIP4 >/dev/null 2>&1
innns $T-h ping -6 -n -c 1 -W 1 $VIP6 >/dev/null 2>&1
innns $T-h ping -6 -n -c 1 -W 1 $OLL%eth0 >/dev/null 2>&1
sleep 0.3
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/q.pcap" >"$RUNDIR/q.txt"
n=$(grep -c " arp $VMAC4 > .* op=reply sender=$VIP4,$VMAC4 " "$RUNDIR/q.txt"); a=$(grep -c " arp .* op=reply sender=$VIP4," "$RUNDIR/q.txt")
[ "$n" -ge 1 ] && [ "$n" = "$a" ] && pass "every ARP reply for $VIP4 is from $VMAC4 ($n of $a)" || { fail "ARP replies for $VIP4: $n from $VMAC4 of $a"; grep " arp " "$RUNDIR/q.txt" | head -6; }
n=$(grep -c " na $VMAC6 > .* target=$VIP6 flags=RSO tlla=$VMAC6$" "$RUNDIR/q.txt"); a=$(grep -c " na .* target=$VIP6 flags=.S" "$RUNDIR/q.txt")
[ "$n" -ge 1 ] && [ "$n" = "$a" ] && pass "every solicited neighbor advertisement for $VIP6 is from $VMAC6 ($n of $a)" || { fail "solicited NAs for $VIP6: $n from $VMAC6 of $a"; grep " na " "$RUNDIR/q.txt" | head -6; }
n=$(grep -c " na $VMAC6 > .* target=$OLL flags=RSO tlla=$VMAC6$" "$RUNDIR/q.txt"); a=$(grep -c " na .* target=$OLL flags=.S" "$RUNDIR/q.txt")
[ "$n" -ge 1 ] && [ "$n" = "$a" ] && pass "  and for $OLL ($n of $a)" || { fail "solicited NAs for $OLL: $n from $VMAC6 of $a"; grep " na " "$RUNDIR/q.txt" | head -6; }

section "a host that holds the virtual MAC reaches the owner's kernel"
# The frames arrive for the virtual MAC. The twin has the interface's MAC, so
# the dataplane readdresses them on the way to it.
hold $VMAC4 $VMAC6
C0=$(ctr "$S1" local-consumed)
once "host -> $VIP4" $T-h $VIP4
once "host -> $VIP6" $T-h -6 $VIP6
once "host -> $OLL, the owner's link-local address" $T-h -6 $OLL%eth0
n=$(( $(ctr "$S1" local-consumed) - C0 ))
[ "$n" -ge 40 ] && pass "they were handed to the twin: the owner's kernel answered (local-consumed +$n for the two global addresses)" || fail "local-consumed rose by $n on r1, want 40 or more"
expect_ok "a service on the owner's kernel is reachable at $VIP4" tcp $VIP4
expect_ok "  and at $VIP6" tcp $VIP6
once "host -> server through the owner" $T-h $SRV4
once "host -> server through the owner, IPv6" $T-h -6 $SRV6
is "the host still holds the virtual MACs" "$(innns $T-h ip neigh show $VIP4 dev eth0 | awk '{print $3}')/$(innns $T-h ip -6 neigh show $VIP6 dev eth0 | awk '{print $3}')" "$VMAC4/$VMAC6"

section "and so does a host that holds the interface MAC"
# What the owner's kernel sends leaves the twin from the interface MAC, its
# own ARP requests included, and a host that hears one learns that MAC.
hold $R1MAC $R1MAC
once "host -> $VIP4" $T-h $VIP4
once "host -> $VIP6" $T-h -6 $VIP6
expect_ok "the service at $VIP4" tcp $VIP4
expect_ok "  and at $VIP6" tcp $VIP6
once "host -> server through the owner" $T-h $SRV4
unhold
once "the owner's kernel -> host" $R1 $HOST4
once "the owner's kernel -> host, IPv6" $R1 -6 $HOST6
once "the owner's kernel -> server" $R1 $SRV4

section "the owner stops (SIGTERM): the Backup takes the addresses"
# The worst case for the host: it holds the owner's interface MAC, which no
# other router ever answers for. The Backup's gratuitous ARP and unsolicited
# neighbor advertisement have to move it.
innns $T-h ip neigh replace $VIP4 dev eth0 lladdr $R1MAC nud reachable
innns $T-h ip -6 neigh replace $VIP6 dev eth0 lladdr $R1MAC nud reachable
pingloss $T-h $SRV4 4 "$RUNDIR/ping.term"
pingloss $T-h $SRV6 4 "$RUNDIR/ping6.term"
sleep 1
is "the host holds the owner's interface MAC for its gateways" "$(nb $VIP4)/$(nb $VIP6)" "$R1MAC/$R1MAC"
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all four, milliseconds after the signal (its skew time is 609)" "$(ms_since "$T0")" 600 1600
lost_pings "$RUNDIR/ping.term"
between "pings lost of one every 20 ms (0.61 s is 30)" "$LOST" 20 80
lost_pings "$RUNDIR/ping6.term"
between "and over IPv6" "$LOST" 20 80
is "the host's gateways are at the virtual MACs now" "$(nb $VIP4)/$(nb $VIP6)" "$VMAC4/$VMAC6"
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
once "host -> $VIP4, r2's dataplane now" $T-h $VIP4
once "host -> $VIP6" $T-h -6 $VIP6
is "r2's twin still holds none of the addresses it took" "$(twin $R2 lcp-${T}b0)" "192.0.2.3/24 2001:db8:1::3/64 "
D0=$(ctr "$S2" vrrp-address)
expect_fail "on r2 the address is held, not owned: its service does not answer at $VIP4" tcp $VIP4
n=$(( $(ctr "$S2" vrrp-address) - D0 ))
[ "$n" -ge 2 ] && pass "r2 counts the attempt as vrrp-address drops (+$n)" || fail "vrrp-address rose by $n on r2, want 2 or more"
expect_ok "r2's service answers at r2's own address" tcp 192.0.2.3

section "the owner starts again and has its addresses back at once"
pingloss $T-h $SRV4 5 "$RUNDIR/ping.back"
pingloss $T-h $SRV6 5 "$RUNDIR/ping6.back"
sleep 0.5
T0=$(date +%s%N)
startr $R1 "$RUNDIR/r1.conf" "$S1" ${T}a1 || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
wait_for 5 all "$S1" a active
between "r1 is Active in all four, milliseconds after its start" "$(ms_since "$T0")" 100 2500
expect_eventually "r2 is Backup again" 3 all "$S2" b backup
lost_pings "$RUNDIR/ping.back"
between "pings lost over the owner's return" "$LOST" 0 10
lost_pings "$RUNDIR/ping6.back"
between "and over IPv6" "$LOST" 0 10
listen $R1
sleep 0.3
is "the owner's new twin holds the owned addresses" "$(twin $R1 lcp-${T}a0)" "$VIP4/24 $VIP6/64 $OLL/64 "
hold $VMAC4 $VMAC6
once "host -> $VIP4 at the virtual MAC, the owner's kernel again" $T-h $VIP4
expect_ok "the owner's service is reachable at $VIP4 again" tcp $VIP4
expect_ok "  and at $VIP6" tcp $VIP6
unhold

finish
