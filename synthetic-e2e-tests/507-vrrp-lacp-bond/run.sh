#!/usr/bin/env bash
# 507 - VRRP on a VLAN of an LACP bond, on two workers.
#
#               host eth0.100  192.0.2.10, 2001:db8:1::10
#                 |            default gateway 192.0.2.1 and 2001:db8:1::1
#     switch  ------------ lan0, a trunk: the virtual router is on VLAN 100
#              pa (802.3ad)         pb (802.3ad)
#              ||                   ||
#      r1  bond0 (e507a0, e507a1)   r2  bond0 (e507b0, e507b1)
#          bond0.100 .2, priority 200   bond0.100 .3
#          e507a2 .2                    e507b2 .3
#              |                    |
#     switch  ------------ lan1 (VRID 20, 198.51.100.1 and 2001:db8:2::1)
#                 |
#               server 198.51.100.10, 2001:db8:2::10
#
# The switch is a namespace: two kernel 802.3ad bonds, one to each router,
# are ports of the bridge the host is on. Every Teraplane interface is AF_XDP
# with two queues, so each router runs two workers.
#
# What it holds Teraplane to:
#   - the virtual router comes up on the bond's VLAN once the bundle has
#     formed, and its advertisements, its gratuitous ARP and its neighbor
#     advertisements leave tagged and ONCE: on one member, not one copy a
#     member;
#   - traffic through the virtual MAC is forwarded by both workers, and the
#     Active Router spreads what it sends over both members;
#   - both workers of the Backup refuse frames for the virtual MAC, on either
#     member, and take the same frames sent to the bond's own MAC;
#   - one member of the Active Router's bond fails: the bundle carries on with
#     the other, and the virtual router does not move;
#   - the switch stops speaking LACP to the Active Router while both links
#     stay up: the bundle is gone, so the router leaves the virtual router
#     (Init, link down) and says nothing more on links that would still carry
#     it, and the Backup takes over. LACP back, it is Backup first and then
#     preempts;
#   - each virtual router tracks the other side (`track bond0` on the uplink,
#     `track <uplink>` on the bond's VLAN). A bond whose links are up and whose
#     bundle is gone is down to the router that tracks it: r1's virtual router
#     on the uplink leaves with a priority 0 advertisement, r2 has the uplink
#     after its skew time, and host -> server works again once r2 has the LAN.
#     Without `track` r1 stayed Active on the uplink and every answer of the
#     server went to a router that could not reach the host. At a start the
#     uplink's virtual router waits for the bundle as the bond's does;
#   - the Active Router stops (SIGTERM): the Backup takes over after its skew
#     time, and when the router starts again it waits for its bundle, is
#     Backup, and preempts.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e507
Q=2
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1 VLL6=fe80::200:5eff:fe00:20a
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
HOST4=192.0.2.10 SRV4=198.51.100.10 SRV6=2001:db8:2::10
I=bond0.100
# a capture on the trunk: libpcap needs to be told about the tag
VF="vlan 100 and (vrrp or (ip6 proto 112) or arp or icmp6)"
kbond_need

# mqlink <rootif> <port> : a link from a router into the switch with Q queues
# at each end, so the sender's flow hash picks the queue, and with it the
# worker, at the far end. The switch's end puts 802.1Q tags in the frame (a
# veth otherwise carries them beside it, where an AF_XDP socket cannot see
# them), and the host's kernel sends nothing of its own from the router's end.
mqlink() {
	ip link del "$1" 2>/dev/null
	ip link add "$1" numrxqueues $Q numtxqueues $Q type veth peer name "$2" netns $T-sw numrxqueues $Q numtxqueues $Q
	ip link set "$1" arp off
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"
	ip link set "$1" up
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
	ip -n $T-sw link set "$2" up
	innns $T-sw ethtool -K "$2" tx off rx off txvlan off >/dev/null 2>&1
	_LINK+=("$1")
}
# lanhost <ns> <port> <bridge> <vid|-> <cidr4> <gw4> <cidr6> <gw6> : a host on a
# LAN. Its link has ONE queue, and that is what lets both workers of a router
# get work: the switch then picks the queue of the router's link by flow hash.
# With a queue for each flow at the host, the frame arrives at the switch with
# the host's choice in it, the switch's second choice comes out as queue 0
# whatever the first was, and one worker forwards everything (measured: 198
# packets on worker 0, 2 on worker 1).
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
conf() { # <file> <name> <port letter> <host part> <group settings>
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 { driver afxdp; queues $Q; }
    ${T}${3}1 { driver afxdp; queues $Q; }
    ${T}${3}2 {
        driver afxdp; queues $Q;
        address 198.51.100.$4/24;
        address 2001:db8:2::$4/64;
        vrrp 20 { address 198.51.100.1; address 2001:db8:2::1; $5 track bond0; }
    }
    bond0 {
        bond { member ${T}${3}0; member ${T}${3}1; lacp active; }
        vlan 100 {
            address 192.0.2.$4/24;
            address 2001:db8:1::$4/64;
            vrrp 10 { address $VIP4; address $VIP6; $5 track ${T}${3}2; }
        }
    }
}
routing {
    table main {
    }
}
CONF
}
# onbond <socket> <state> : the two virtual routers on the bond's VLAN
# all <socket> <port letter> <state> : those and the two on the uplink
onbond() { vr_is "$1" $I 10 ipv4 state "$2" && vr_is "$1" $I 10 ipv6 state "$2"; }
all() { onbond "$1" "$3" && vr_is "$1" ${T}${2}2 20 ipv4 state "$3" && vr_is "$1" ${T}${2}2 20 ipv6 state "$3"; }
# upl <socket> <port letter> <state> : the two virtual routers on the uplink
upl() { vr_is "$1" ${T}${2}2 20 ipv4 state "$3" && vr_is "$1" ${T}${2}2 20 ipv6 state "$3"; }
# together <what> : r1's virtual routers on the uplink and on the bond's VLAN
# have been Active for the same time, to 0.3 s. Without `track bond0` the one
# on the uplink does not wait for the bundle and is Active seconds earlier.
together() {
	local d
	d=$(rc "$S1" -json show vrrp 2>/dev/null | python3 -c '
import json, sys
t = {r["interface"]: r["stateSeconds"] for r in json.load(sys.stdin)["routers"] if r["family"] == "ipv4" and r["state"] == "active"}
print(int(abs(t[sys.argv[1]] - t[sys.argv[2]]) * 1000))' ${T}a2 $I 2>/dev/null)
	[ -n "$d" ] && [ "$d" -le 300 ] && pass "$1: Active on the uplink and on $I $d ms apart" || fail "$1: Active on the uplink and on $I [$d] ms apart, want 300 or less"
}
# vt <pcap> <tcpdump filter> <text> : when the first IPv4 advertisement with
# that text was captured, in milliseconds since the epoch; empty for none
vt() { tcpdump -tt -n -r "$1" $2 2>/dev/null | awk -v t="$3" 'index($0, t) { printf "%.0f\n", $1 * 1000; exit }'; }
# bundled <socket> <port letter> : both members in the bundle, at both ends
bundled() {
	lacp_is "$1" bond0 ${T}${2}0 state distributing && lacp_is "$1" bond0 ${T}${2}1 state distributing &&
		kbond_bundled $T-sw p$2 ${2}0 && kbond_bundled $T-sw p$2 ${2}1
}
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
# watch <seconds> <name> [IPv4 target] [IPv6 target] : ping every 20 ms
# loss <what> <low> <high> : how many of those went unanswered
watch() { W4=${3:-$VIP4}; W6=${4:-$VIP6}; pingloss $T-h $W4 "$1" "$RUNDIR/ping.$2"; pingloss $T-h $W6 "$1" "$RUNDIR/ping6.$2"; W=$2; }
loss() {
	lost_pings "$RUNDIR/ping.$W"; between "$1, pings to $W4 lost of one every 20 ms" "$LOST" "$2" "$3"
	lost_pings "$RUNDIR/ping6.$W"; between "  and to $W6" "$LOST" "$2" "$3"
}
# outage <what> <low ms> <high ms> : for how long those went unanswered, in
# milliseconds: the longest time between two answers, by ping's own time stamps
# (pingloss asks for them). For a bound that stands for a protocol time. A count
# of pings is not a time: "every 20 ms" is the pause between two pings, and on a
# busy machine ping sends fewer than fifty a second. -1 with fewer than two
# answers.
outage_ms() {
	awk '/^\[[0-9.]+\] .*bytes from/ { t = substr($1, 2) + 0; if (n++ && t - last > max) max = t - last; last = t }
		END { printf "%d", (n > 1) ? max * 1000 : -1 }' "$1"
}
outage() {
	lost_pings "$RUNDIR/ping.$W"; between "$1, milliseconds without an answer from $W4 ($LOST pings lost)" "$(outage_ms "$RUNDIR/ping.$W")" "$2" "$3"
	lost_pings "$RUNDIR/ping6.$W"; between "  and from $W6 ($LOST pings lost)" "$(outage_ms "$RUNDIR/ping6.$W")" "$2" "$3"
}
# wrx <socket> : what each worker has received so far: "<worker 0> <worker 1>"
wrx() {
	rc "$1" -json show workers 2>/dev/null | python3 -c "
import json, sys
print(' '.join(str(w.get('rxPackets', 0)) for w in sorted(json.load(sys.stdin), key=lambda w: w['id'])))"
}
both_workers() { # <what> <wrx before> <wrx after>
	local b0 b1 a0 a1; read -r b0 b1 <<<"$2"; read -r a0 a1 <<<"$3"
	[ $((a0 - b0)) -ge 20 ] && [ $((a1 - b1)) -ge 20 ] && pass "$1: both workers handled it ($((a0 - b0)) and $((a1 - b1)) packets)" ||
		fail "$1: worker 0 +$((a0 - b0)), worker 1 +$((a1 - b1)) packets, want a share on each"
}
# gaps <file> <ERE> : how many lines match, and the shortest time between two
# of them in milliseconds: "<count> <shortest>"
gaps() {
	grep -E -- "$2" "$1" | awk '{ if (NR > 1) { g = ($1 - p) * 1000; if (min == "" || g < min) min = g }; p = $1 } END { printf "%d %d\n", NR, (min == "" ? 99999 : min) }'
}
# raw <member> <dst mac> <first source port> : 64 UDP flows, 3 packets each,
# from the host's address to the server, tagged 100, put straight on one of
# the switch's member links. The flows differ in length as well as port: for
# a tagged frame from a packet socket the kernel's queue hash does not reach
# the ports, so with one length they would all reach one worker.
# raw_to_srv <member> <dst mac> <port> : send them, print how many of the 192
# reached the server. The capture is one that counts a burst (capture_burst in
# lib/common.sh): it waits for all 192, or until nothing more comes.
# srv_totals : that capture's own totals, for a count that is wrong.
raw() {
	innns $T-sw python3 - "$1" "$HMAC" "$2" $HOST4 $SRV4 100 "$3" <<'PY'
import socket, struct, sys
iface, smac, dmac, src, dst, vid, base = sys.argv[1:8]
vid, base = int(vid), int(base)
mac = lambda m: bytes.fromhex(m.replace(":", ""))
def csum(b):
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff)
    return ~(s + (s >> 16)) & 0xffff
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
eth = mac(dmac) + mac(smac) + struct.pack("!HH", 0x8100, vid) + b"\x08\x00"
for sport in range(base, base + 64):
    n = 32 + (sport - base) % 16
    udp = struct.pack("!HHHH", sport, 9000, 8 + n, 0) + b"x" * n
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), sport, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    ip = ip[:10] + struct.pack("!H", csum(ip)) + ip[12:]
    for _ in range(3):
        s.send(eth + ip + udp)
PY
}
raw_to_srv() {
	rm -f "$RUNDIR/srv.pcap"
	capture_burst $T-s eth0 "udp and dst port 9000 and src host $HOST4" "$RUNDIR/srv.pcap" >/dev/null; local c=$_CAP_PID
	raw "$@"
	capture_settle 192 "$RUNDIR/srv.pcap"
	capture_end "$c"
	capture_count "$RUNDIR/srv.pcap"
}
srv_totals() { echo "the capture at the server: $(capture_totals "$RUNDIR/srv.pcap")"; }
# fdb <mac> : the switch port lan0 has learned that MAC on
fdb() { bridge -n $T-sw fdb show br lan0 2>/dev/null | awk -v m="$1" '$1 == m && !/self/ { print $3; exit }'; }

section "Topology (two routers, each with an LACP bond of two two-queue AF_XDP links to the switch)"
vrswitch $T-sw lan0 lan1
for r in a b; do
	mqlink ${T}${r}0 ${r}0
	mqlink ${T}${r}1 ${r}1
	mqlink ${T}${r}2 ${r}2
	ip -n $T-sw link set ${r}2 master lan1
	kbond $T-sw p$r - "lacp_rate fast" ${r}0 ${r}1
	ip -n $T-sw link set p$r master lan0
done
lanhost $T-h h0 lan0 100 $HOST4/24 $VIP4 2001:db8:1::10/64 $VIP6
lanhost $T-s s0 lan1 - $SRV4/24 198.51.100.1 $SRV6/64 2001:db8:2::1
HMAC=$(innns $T-h cat /sys/class/net/eth0/address)
conf "$RUNDIR/r1.conf" r1 a 2 "priority 200;"
conf "$RUNDIR/r2.conf" r2 b 3 ""
capture $T-sw pa "-Q in $VF" "$RUNDIR/pa.pcap"; CAPA=$_CAP_PID
capture $T-sw pb "-Q in $VF" "$RUNDIR/pb.pcap"; CAPB=$_CAP_PID
for m in a0 a1; do capture $T-sw $m "-Q in $VF" "$RUNDIR/$m.pcap"; eval "C_$m=$_CAP_PID"; done
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
B1=$(lacp_field "$S1" bond0 - mac); B2=$(lacp_field "$S2" bond0 - mac)
info "r1 bond0 $B1, r2 bond0 $B2"
for s in "$S1" "$S2"; do
	n=$(rc "$s" -json show workers 2>/dev/null | python3 -c "import json, sys; print(len(json.load(sys.stdin)))" 2>/dev/null)
	[ "$n" = $Q ] && pass "$(basename "$s" .sock): $Q workers" || fail "$(basename "$s" .sock): [$n] workers, want $Q"
done

section "the bundles form, then the virtual router comes up on the bond's VLAN"
onbond "$S1" init && pass "r1: no bundle yet, the virtual router on $I waits (Init)" || info "r1 on $I at start: $(vr_field "$S1" $I 10 ipv4 state)"
expect_eventually "r1's bundle: both members, at both ends" 20 bundled "$S1" a
expect_eventually "r2's bundle: both members, at both ends" 20 bundled "$S2" b
expect_eventually "r1 is the Active Router in all four virtual routers" 12 all "$S1" a active
info "$(ms_since "$T0") ms after its start"
together "the uplink's virtual router waited for the bundle"
is "r1's virtual routers on the uplink track the bond" "$(vr_tracks "$S1" ${T}a2 20 ipv4)/$(vr_tracks "$S1" ${T}a2 20 ipv6)" "bond0:up:0/bond0:up:0"
is "and those on the bond's VLAN the uplink" "$(vr_tracks "$S1" $I 10 ipv4)/$(vr_tracks "$S1" $I 10 ipv6)" "${T}a2:up:0/${T}a2:up:0"
sleep 3
all "$S2" b backup && pass "r2 is Backup in all four" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
rc "$S1" show vrrp 2>/dev/null | sed 's/^/    /'
kill $CAPA $CAPB $C_a0 $C_a1 2>/dev/null; wait $CAPA $CAPB $C_a0 $C_a1 2>/dev/null
for f in pa pb a0 a1; do vdump "$RUNDIR/$f.pcap" >"$RUNDIR/$f.txt"; done
LL1=$(vr_field "$S1" $I 10 ipv6 source)
A4=" advert $VMAC4 > 01:00:5e:00:00:12 vlan=100 192.0.2.2 > 224.0.0.18 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VIP4 csum=message len=[0-9]+$"
A6=" advert $VMAC6 > 33:33:00:00:00:12 vlan=100 $LL1 > ff02::12 ttl=255 tos=0xc0 v3 vrid=10 prio=200 int=1.00 addrs=$VLL6,$VIP6 csum=pseudo len=[0-9]+$"
read -r n g <<<"$(gaps "$RUNDIR/pa.txt" "$A4")"
[ "$n" -ge 3 ] && [ "$g" -ge 900 ] && pass "IPv4 advertisements on the bond: tagged 100, one a second, one copy each ($n seen, never closer than $g ms)" ||
	{ fail "$n IPv4 advertisements in the expected form, the closest two $g ms apart (want 3 or more, 900 ms or more)"; grep " advert " "$RUNDIR/pa.txt" | head -4; }
read -r n g <<<"$(gaps "$RUNDIR/pa.txt" "$A6")"
[ "$n" -ge 3 ] && [ "$g" -ge 900 ] && pass "and the IPv6 ones ($n seen, never closer than $g ms)" ||
	{ fail "$n IPv6 advertisements in the expected form, the closest two $g ms apart"; grep " advert .*ff02::12" "$RUNDIR/pa.txt" | head -4; }
m=$(grep -c " advert " "$RUNDIR/pa.txt")
[ "$m" = "$(( $(grep -cE "$A4" "$RUNDIR/pa.txt") + $(grep -cE "$A6" "$RUNDIR/pa.txt") ))" ] && pass "r1 sent no advertisement in any other form" || fail "$m advertisements from r1 in all: some in another form"
info "by member: $(grep -c " advert " "$RUNDIR/a0.txt") advertisements on ${T}a0, $(grep -c " advert " "$RUNDIR/a1.txt") on ${T}a1"
[ "$(( $(grep -c " advert " "$RUNDIR/a0.txt") + $(grep -c " advert " "$RUNDIR/a1.txt") ))" = "$m" ] && pass "the two members together carried each advertisement once" ||
	fail "the members carried $(grep -c " advert " "$RUNDIR/a0.txt") + $(grep -c " advert " "$RUNDIR/a1.txt") advertisements, the bond $m"
n=$(grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=100 op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/pa.txt")
[ "$n" = 1 ] && pass "one gratuitous ARP, tagged: one for the bond, not one a member" || fail "$n gratuitous ARPs in the expected form, want 1"
n=$(grep -cE " na $VMAC6 > 33:33:00:00:00:01 vlan=100 .* flags=R-O tlla=$VMAC6$" "$RUNDIR/pa.txt")
[ "$n" = 2 ] && pass "two unsolicited neighbor advertisements, tagged (the link-local and the global address)" || fail "$n tagged neighbor advertisements, want 2"
n=$(grep -cE " ($VMAC4|$VMAC6) > " "$RUNDIR/pb.txt"); m=$(grep -c " advert " "$RUNDIR/pb.txt")
[ "$n" = 0 ] && [ "$m" = 0 ] && pass "r2, Backup, sent nothing from a virtual MAC and no advertisement" || { fail "r2 sent $n frames from a virtual MAC, $m advertisements"; head -4 "$RUNDIR/pb.txt"; }
[ "$(fdb $VMAC4)" = pa ] && pass "the switch has $VMAC4 on its bond to r1" || fail "the switch has $VMAC4 on [$(fdb $VMAC4)]"

section "traffic through the virtual router: both workers, both members"
expect_ping "host -> $VIP4" $T-h $VIP4
expect_ping6 "host -> $VIP6" $T-h $VIP6
expect_ping "host -> server" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "the host's gateway is at $VMAC4" || fail "the host has $VIP4 at [$(innns $T-h ip -4 neigh show $VIP4)]"
W0=$(wrx "$S1")
SPREAD_VLAN=100 spread $T-s $SRV4 $HOST4 $T-sw a0 a1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "server -> host: 192 packets, tagged 100, spread over both members of r1's bond (${SPREAD[0]} + ${SPREAD[1]})" || fail "server -> host spread: ${SPREAD[*]}, want 192 in all and some on each (${SPREAD_STATS[*]})"
both_workers "server -> host" "$W0" "$(wrx "$S1")"
W0=$(wrx "$S1")
rm -f "$RUNDIR/srv.pcap"
capture_burst $T-s eth0 "udp and dst port 9000 and src host $HOST4" "$RUNDIR/srv.pcap"; C=$_CAP_PID
for m in a0 a1; do capture_burst $T-sw $m "-Q out vlan 100 and udp and dst port 9000" "$RUNDIR/out.$m.pcap"; eval "C_$m=$_CAP_PID"; done
udp_flows $T-h $HOST4 $SRV4 21000
capture_settle 192 "$RUNDIR/srv.pcap" "$RUNDIR/out.a0.pcap" "$RUNDIR/out.a1.pcap"
capture_end $C $C_a0 $C_a1
n=$(capture_count "$RUNDIR/srv.pcap")
[ "$n" -eq 192 ] && pass "host -> server: all 192 packets, sent to the virtual MAC, arrived" || fail "host -> server: $n of 192 arrived ($(srv_totals))"
both_workers "host -> server (frames for the virtual MAC)" "$W0" "$(wrx "$S1")"
info "the switch's bond sent them $(tcpdump -n -r "$RUNDIR/out.a0.pcap" 2>/dev/null | wc -l) on a0 and $(tcpdump -n -r "$RUNDIR/out.a1.pcap" 2>/dev/null | wc -l) on a1"

section "the Backup: both workers refuse frames for the virtual MAC, on either member"
D0=$(vr_drops "$S2"); W0=$(wrx "$S2")
n=$(raw_to_srv b0 $VMAC4 22000)
[ "$n" -eq 0 ] && pass "none of 192 frames for $VMAC4 put on ${T}b0 reached the server" || fail "$n of 192 frames for the virtual MAC on ${T}b0 were forwarded by the Backup ($(srv_totals))"
n=$(raw_to_srv b1 $VMAC4 23000)
[ "$n" -eq 0 ] && pass "none of 192 put on ${T}b1" || fail "$n of 192 frames for the virtual MAC on ${T}b1 were forwarded by the Backup ($(srv_totals))"
both_workers "those frames" "$W0" "$(wrx "$S2")"
D1=$(vr_drops "$S2")
[ $((D1 - D0)) -ge 384 ] && [ $((D1 - D0)) -le 400 ] && pass "they were counted: vrrp-not-active +$((D1 - D0)) for 384 frames" || fail "vrrp-not-active +$((D1 - D0)), want 384"
expect_ping "server -> r2's own address (so r2 has the server's MAC before the next frames)" $T-s 198.51.100.3
n=$(raw_to_srv b1 "$B2" 24000)
[ "$n" -eq 192 ] && pass "the same frames to the bond's own MAC: 192 of 192 forwarded (the lab can fail)" || fail "$n of 192 frames to r2's own MAC reached the server ($(srv_totals))"
n=$(raw_to_srv a1 $VMAC4 25000)
[ "$n" -eq 192 ] && pass "and for $VMAC4 on the Active Router's ${T}a1: 192 of 192 forwarded" || fail "$n of 192 frames for the virtual MAC on ${T}a1 reached the server ($(srv_totals))"

section "one member of the Active Router's bond fails: the virtual router does not move"
watch 6 member $SRV4 $SRV6
sleep 1
ip -n $T-sw link set a0 down
expect_eventually "${T}a0 is out of the bundle" 5 lacp_is "$S1" bond0 ${T}a0 up false
sleep 2
all "$S1" a active && pass "r1 is still Active in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
all "$S2" b backup && pass "r2 is still Backup in all four" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
SPREAD_VLAN=100 spread $T-s $SRV4 $HOST4 $T-sw a1
[ "${SPREAD[0]}" -eq 192 ] && pass "server -> host: all 192 packets on the member that is left" || fail "server -> host with a0 down: ${SPREAD[0]} of 192 on ${T}a1 (${SPREAD_STATS[*]})"
ip -n $T-sw link set a0 up
expect_eventually "the link is back: both members in the bundle" 20 bundled "$S1" a
loss "over the failure and the return (host -> server)" 0 25
all "$S1" a active && all "$S2" b backup && pass "and nothing moved" || fail "the states moved"
[ "$(vr_field "$S2" $I 10 ipv4 counters.becameActive)" = "" ] || [ "$(vr_field "$S2" $I 10 ipv4 counters.becameActive)" = 0 ] && pass "r2 has never been Active" || fail "r2 became Active $(vr_field "$S2" $I 10 ipv4 counters.becameActive) times"

section "the switch stops speaking LACP to the Active Router; both links stay up"
# The switch's bond stops taking frames from these links too, so what r1 sends
# from here on can only be seen on the links themselves.
for m in a0 a1; do capture $T-sw $m "-Q in $VF" "$RUNDIR/cut.$m.pcap"; eval "C_$m=$_CAP_PID"; done
for m in a2 b2; do capture $T-sw $m "-Q in vrrp" "$RUNDIR/cut.$m.pcap"; eval "C_$m=$_CAP_PID"; done
L0=$(lacp_drops "$S1" tx)
Z0=$(( $(vr_field "$S2" ${T}b2 20 ipv4 counters.priorityZeroRx) + 0 ))
watch 11 lacp $SRV4 $SRV6
sleep 1
T0=$(date +%s%N)
for m in a0 a1; do
	innns $T-sw tc qdisc add dev $m clsact
	innns $T-sw tc filter add dev $m ingress protocol 0x8809 matchall action drop
	innns $T-sw tc filter add dev $m egress protocol 0x8809 matchall action drop
done
wait_for 8 onbond "$S1" init
between "r1 has left the virtual router on $I, milliseconds after the switch's last LACPDU (LACP times out after 3 s)" "$(ms_since "$T0")" 1900 4500
for m in a0 a1; do capture $T-sw $m "-Q in $VF" "$RUNDIR/after.$m.pcap"; eval "D_$m=$_CAP_PID"; done
[ "$(vr_field "$S1" $I 10 ipv4 linkUp)" = false ] && pass "show vrrp on r1 says the link is down" || fail "r1 linkUp is [$(vr_field "$S1" $I 10 ipv4 linkUp)]"
expect_show "in words: init (link down)" "$S1" "$I +10 +ipv4 +init \(link down\)" -- show vrrp
expect_eventually "r1's virtual routers on the uplink have left too" 2 upl "$S1" a init
is "held out by the bond, their own link up" "$(vr_field "$S1" ${T}a2 20 ipv4 heldBy)/$(vr_field "$S1" ${T}a2 20 ipv4 linkUp)" "bond0/true"
is "the bond is down to what tracks it, with both its links up" "$(vr_tracks "$S1" ${T}a2 20 ipv4)" "bond0:down:0"
expect_show "in words: init (bond0 down)" "$S1" "${T}a2 +20 +ipv4 +init \(bond0 down\)" -- show vrrp
expect_eventually "r2 is Active on the uplink" 3 upl "$S2" b active
[ "$(cat /sys/class/net/${T}a0/operstate)$(cat /sys/class/net/${T}a1/operstate)" = upup ] && pass "both of r1's links are still up" || fail "r1's links: $(cat /sys/class/net/${T}a0/operstate) $(cat /sys/class/net/${T}a1/operstate)"
wait_for 8 onbond "$S2" active
# The last LACPDU was up to a second before T0, and r1's last advertisement up to a second before its bundle went:
# from 2.0 + 2.61 s to 3.0 + 3.61 s after T0.
between "r2 is Active on $I, milliseconds after the switch went silent (LACP's 3 s and its 3.61 s Active Down Interval, each less up to 1 s)" "$(ms_since "$T0")" 4500 8500
# How long host -> server is cut here is a protocol time, not a measure of this
# machine. r1 advertises once a second for as long as it has its bundle. r2 is
# Active 3.61 s after the last advertisement that reached it (its Active Down
# Interval: three advertisement intervals and its skew time of 0.609 s). That
# advertisement left r1 up to a whole interval before the bundle went: 1.00 s.
# And the bundle does not go at once. Each member times out 3 s after its own
# last LACPDU, and those of the two members are up to a second apart. The
# advertisements all go by one member. When the switch drops that one first, a
# ping by the other is still answered for as long: another 1.00 s. So the cut
# is from 1.61 s to 3.61 s. (Seen with the switch's own member states recorded:
# three cuts of 2.41 to 2.48 s, each with pings answered for 0.2 to 0.4 s after
# the advertisements' member had gone.) The low bound is a tenth of a second
# less. It is still far above the 0.6 s after which r2 takes
# over when r1 says goodbye.
# The high bound is as it was, 260 pings at 20 ms: 3.61 s and r2's takeover.
outage "over the failure (host -> server)" 1510 5200
sleep 1.5
kill $C_a0 $C_a1 $C_a2 $C_b2 $D_a0 $D_a1 2>/dev/null; wait $C_a0 $C_a1 $C_a2 $C_b2 $D_a0 $D_a1 2>/dev/null
n=$(tcpdump -n -r "$RUNDIR/cut.a2.pcap" 2>/dev/null | grep -c "vrid 20, prio 0,")
[ "$n" = 1 ] && pass "r1 said goodbye on the uplink: one IPv4 advertisement at priority 0" || fail "r1 sent $n IPv4 advertisements at priority 0 on the uplink, want 1"
BYE=$(vt "$RUNDIR/cut.a2.pcap" "" "vrid 20, prio 0,"); NEW=$(vt "$RUNDIR/cut.b2.pcap" "" "vrid 20, prio 100,")
if [ -n "$BYE" ] && [ -n "$NEW" ]; then
	between "r2's first advertisement on the uplink, milliseconds after r1's goodbye there (its skew time is 609)" "$((NEW - BYE))" 550 900
else
	fail "r1's goodbye [$BYE] or r2's first advertisement [$NEW] is not in the captures on the uplink"
fi
n=$(tcpdump -tt -n -r "$RUNDIR/cut.a2.pcap" 2>/dev/null | awk -v bye="${BYE:-0}" '$1 * 1000 > bye + 1' | grep -c "vrid 20")
[ "$n" = 0 ] && pass "and r1 advertised nothing on the uplink after it" || fail "r1 sent $n advertisements on the uplink after its goodbye"
n=$(( $(vr_field "$S2" ${T}b2 20 ipv4 counters.priorityZeroRx) + 0 - Z0 ))
[ "$n" = 1 ] && pass "r2 counted the goodbye: priorityZeroRx +1 on the uplink" || fail "r2's priorityZeroRx on the uplink rose by $n, want 1"
for m in a0 a1; do vdump "$RUNDIR/cut.$m.pcap" >"$RUNDIR/cut.$m.txt"; vdump "$RUNDIR/after.$m.pcap" >"$RUNDIR/after.$m.txt"; done
n=$(cat "$RUNDIR"/cut.a[01].txt | grep -c " advert ")
[ "$n" -ge 4 ] && pass "until LACP timed out r1 went on advertising on its links ($n advertisements seen there)" || fail "the capture on r1's links saw $n advertisements before the timeout, want 4 or more"
n=$(cat "$RUNDIR"/cut.a[01].txt | grep -c " prio=0 ")
[ "$n" = 0 ] && pass "its goodbye (priority 0) did not leave on a link outside the bundle" || { fail "r1 sent $n advertisements at priority 0 on links outside the bundle"; grep -h " prio=0 " "$RUNDIR"/cut.a[01].txt | head -4; }
n=$(cat "$RUNDIR"/after.a[01].txt | grep -c .)
[ "$n" = 0 ] && pass "and from then on it put no advertisement, ARP or neighbor advertisement on them" || { fail "r1 sent $n such frames on a bond that is not a bundle"; cat "$RUNDIR"/after.a[01].txt | head -4; }
n=$(( $(lacp_drops "$S1" tx) - L0 ))
[ "$n" -ge 2 ] && pass "it counted what it did not send: lacp-not-distributing +$n (the two goodbyes)" || fail "lacp-not-distributing +$n, want 2 or more"
expect_eventually "the switch has $VMAC4 on its bond to r2" 3 bash -c "[ \"\$(bridge -n $T-sw fdb show br lan0 | awk '\$1 == \"$VMAC4\" && !/self/ { print \$3; exit }')\" = pb ]"
expect_ping "host -> $VIP4, now r2" $T-h $VIP4
expect_ping6 "host -> $VIP6, now r2" $T-h $VIP6
# Only the LAN side of r1 failed. `track bond0` is what moved the uplink with
# it: without it r1 stays the Active Router there, and the server's answers go
# to a router that cannot reach the host (measured before the statement was
# there: 5 pings sent, none answered).
all "$S2" b active && pass "r2 is Active in all four" || fail "r2: $(rc "$S2" show vrrp 2>&1 | head -6)"
all "$S1" a init && pass "r1 is Init in all four" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
expect_ping "host -> server, through r2 both ways" $T-h $SRV4
expect_ping6 "host -> server, IPv6" $T-h $SRV6
expect_ping "server -> host" $T-s $HOST4

section "LACP is back: r1 is Backup first, then preempts"
watch 9 back $SRV4 $SRV6
sleep 0.5
for m in a0 a1; do innns $T-sw tc qdisc del dev $m clsact; done
T0=$(date +%s%N)
wait_for 10 all "$S1" a backup && pass "the bundle is back: r1 is Backup first, in all four ($(ms_since "$T0") ms)" || fail "r1 after LACP came back: $(rc "$S1" show vrrp 2>&1 | head -6)"
T1=$(date +%s%N)
all "$S2" b active && pass "  and r2 is still Active in all four" || fail "r2 gave way before r1 asked"
wait_for 10 all "$S1" a active
between "r1 preempts in all four, milliseconds after it became Backup (its Active Down Interval is 3219)" "$(ms_since "$T1")" 2700 4300
together "both sides came back as one"
expect_eventually "r2 is Backup again in all four" 3 all "$S2" b backup
expect_eventually "both members in r1's bundle, at both ends" 20 bundled "$S1" a
loss "over the return (host -> server)" 0 10
[ "$(fdb $VMAC4)" = pa ] && pass "the switch has $VMAC4 on its bond to r1 again" || fail "the switch has $VMAC4 on [$(fdb $VMAC4)]"
expect_ping "host -> server" $T-h $SRV4

section "the Active Router stops (SIGTERM)"
capture $T-sw pa "-Q in $VF" "$RUNDIR/pa3.pcap"; CAPA=$_CAP_PID
watch 4 term $SRV4 $SRV6
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 all "$S2" b active
between "r2 is Active in all four, milliseconds after the signal (its skew time is 609)" "$(ms_since "$T0")" 600 1600
loss "host -> server" 20 80
kill $CAPA 2>/dev/null; wait $CAPA 2>/dev/null
vdump "$RUNDIR/pa3.pcap" >"$RUNDIR/pa3.txt"
n=$(grep -c " advert .* 192.0.2.2 > .* prio=0 " "$RUNDIR/pa3.txt")
[ "$n" = 1 ] && pass "r1 sent one IPv4 advertisement at priority 0 on the bond" || fail "r1 sent $n IPv4 advertisements at priority 0, want 1"
n=$(grep -c " advert .* $LL1 > .* prio=0 " "$RUNDIR/pa3.txt")
[ "$n" = 1 ] && pass "and one for IPv6" || fail "r1 sent $n IPv6 advertisements at priority 0, want 1"
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "r1 has exited" || fail "r1 is still running"
expect_ping "host -> server through r2" $T-h $SRV4
expect_ping6 "host -> server through r2, IPv6" $T-h $SRV6
W0=$(wrx "$S2")
SPREAD_VLAN=100 spread $T-s $SRV4 $HOST4 $T-sw b0 b1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] &&
	pass "server -> host through r2: 192 packets over both members of its bond (${SPREAD[0]} + ${SPREAD[1]})" || fail "server -> host through r2: ${SPREAD[*]} (${SPREAD_STATS[*]})"
both_workers "server -> host through r2" "$W0" "$(wrx "$S2")"

section "r1 starts again: it waits for its bundle, is Backup, then preempts"
watch 12 restart $SRV4 $SRV6
rm -f "$S1"
T0=$(date +%s%N)
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
all "$S2" b active && pass "r2 is still Active" || fail "r2 gave way before r1 asked"
wait_for 20 all "$S1" a active
info "r1 is Active in all four $(ms_since "$T0") ms after its start"
all "$S1" a active && pass "r1 is the Active Router again" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -6)"
together "after the restart the uplink's virtual router waited for the bundle again"
expect_eventually "r2 is Backup again" 3 all "$S2" b backup
expect_eventually "both members in r1's bundle, at both ends" 20 bundled "$S1" a
loss "over the restart and the preemption (host -> server)" 0 10
[ "$(lacp_field "$S1" bond0 - mac)" = "$B1" ] && pass "r1's bond has the same MAC as before ($B1)" || fail "r1's bond MAC changed: $B1, then $(lacp_field "$S1" bond0 - mac)"

section "counters"
for s in "$S1" "$S2"; do
	p=$(rc "$s" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 == "panics" { print $2 }')
	[ "${p:-0}" = 0 ] && pass "$(basename "$s" .sock): panics counter is zero" || fail "$(basename "$s" .sock): panics $p"
done
finish
