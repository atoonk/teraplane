#!/usr/bin/env bash
# 526 - A following virtual router beside keepalived doing the same thing.
#
#                 server 192.0.2.10, 2001:db8:1::10
#                   |
#            ---------------- uplink LAN: VRID 10, IPv4 and IPv6
#             |            |
#        Teraplane .2   keepalived .3 (a Linux router in a namespace)
#             |            |
#            ---------------- inside LAN: no router has an address of its own
#                   |          gateway 198.51.100.1/24 and 2001:db8:2::1/64
#                 host 198.51.100.10, 2001:db8:2::10
#
# keepalived runs VRRP on the uplink only and brings the inside gateway with
# it: `virtual_ipaddress_excluded { 198.51.100.1/24 dev eth1 }`, the address
# on another interface that is not in the advertisement. Teraplane does the
# same with `follow`. Neither speaks VRRP on the inside LAN.
#
# What it holds Teraplane to:
#   - keepalived alone holds the gateway; what it puts on the inside LAN is
#     recorded: a gratuitous ARP from its own MAC, no advertisement;
#   - Teraplane joins with the higher priority and takes the uplink; its
#     follower takes the inside LAN in the same step; keepalived removes its
#     address there; the host's gateway moves to the virtual MAC by
#     Teraplane's gratuitous ARP and neighbor advertisement;
#   - the two agree on the uplink: no discard, no address mismatch (the
#     address the follower brings is in neither router's advertisement);
#   - Teraplane stops: keepalived holds both LANs after its skew time and the
#     host's gateway moves to keepalived's MAC; Teraplane starts again and
#     preempts on both;
#   - with keepalived at the higher priority Teraplane is Backup on both and
#     has no route to the inside subnet; keepalived stops and Teraplane has
#     both;
#   - no advertisement on the inside LAN from either, through all of it.
#
# Taking over from keepalived costs up to one advertisement interval here;
# see the note at the first hand-over.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
command -v keepalived >/dev/null 2>&1 || { echo "SKIP: keepalived is not installed"; exit $E2E_SKIP; }
T=e526
S1="$RUNDIR/$T-1.sock"
K=$T-k
UP4=192.0.2.1 UP6=2001:db8:1::1 ULL6=fe80::200:5eff:fe00:20a
VIP4=198.51.100.1 VIP6=2001:db8:2::1
VMAC4=00:00:5e:00:01:14 VMAC6=00:00:5e:00:02:14
SRV4=192.0.2.10 SRV6=2001:db8:1::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
info "$(keepalived --version 2>&1 | head -1)"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrhost $T-s $T-sw s0 lan0 $SRV4/24 $UP4 $SRV6/64 $UP6
vrhost $T-h $T-sw h0 lan1 198.51.100.10/24 $VIP4 2001:db8:2::10/64 $VIP6
nsadd $K
innns $K sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 \
	net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
	net.ipv6.conf.default.dad_transmits=0 net.ipv6.conf.all.dad_transmits=0
kport() { # <switch port> <bridge> <interface> [cidr4 cidr6]
	ip -n $T-sw link add "$1" type veth peer name "$3" netns $K
	ip -n $T-sw link set "$1" master "$2"
	ip -n $T-sw link set "$1" up
	innns $K ethtool -K "$3" tx off rx off >/dev/null 2>&1
	innns $T-sw ethtool -K "$1" tx off rx off >/dev/null 2>&1
	ip -n $K link set "$3" up
	[ -n "${4:-}" ] || return 0
	ip -n $K addr add "$4" dev "$3"
	ip -n $K -6 addr add "$5" dev "$3" nodad
}
kport k0 lan0 eth0 192.0.2.3/24 2001:db8:1::3/64
kport k1 lan1 eth1
KMAC1=$(innns $K cat /sys/class/net/eth1/address)

tconf() { # <file> <priority>
	cat >"$1" <<CONF
system {
    hostname r1;
}
interfaces {
    ${T}a0 {
        driver afpacket;
        address 192.0.2.2/24;
        address 2001:db8:1::2/64;
        vrrp 10 { address $UP4; address $UP6; priority $2; }
    }
    ${T}a1 {
        driver afpacket;
        vrrp 20 { address $VIP4/24; address $VIP6/64; follow ${T}a0 vrrp 10; }
    }
}
routing {
    table main {
    }
}
CONF
}
tconf "$RUNDIR/r1.conf" 200
tconf "$RUNDIR/r1.low.conf" 50
cat >"$RUNDIR/ka.conf" <<CONF
global_defs {
    router_id $K
}
vrrp_instance U4 {
    state BACKUP
    interface eth0
    virtual_router_id 10
    priority 100
    advert_int 1
    version 3
    use_vmac
    virtual_ipaddress {
        $UP4
    }
    virtual_ipaddress_excluded {
        $VIP4/24 dev eth1
    }
}
vrrp_instance U6 {
    state BACKUP
    interface eth0
    virtual_router_id 10
    priority 100
    advert_int 1
    version 3
    use_vmac
    native_ipv6
    virtual_ipaddress {
        $ULL6
        $UP6
    }
    virtual_ipaddress_excluded {
        $VIP6/64 dev eth1
    }
}
CONF
KN=0 KPID="" KLOG=""
ka_start() {
	KN=$((KN + 1)); KLOG="$RUNDIR/ka.$KN.log"
	ip netns exec $K keepalived -n -l -D -f "$RUNDIR/ka.conf" -p "$RUNDIR/ka.pid" -r "$RUNDIR/ka-vrrp.pid" --vrrp >"$KLOG" 2>&1 &
	KPID=$!; _PIDS+=("$KPID")
}
ka_stop() {
	[ -n "$KPID" ] || return 0
	kill -TERM "$KPID" 2>/dev/null; wait "$KPID" 2>/dev/null; KPID=""
}
ka_state() { grep -aE "\($1\) Entering [A-Z]+ STATE" "$KLOG" | tail -1 | sed -E 's/.*Entering ([A-Z]+) STATE.*/\1/'; }
ka_all() { [ "$(ka_state U4)" = "$1" ] && [ "$(ka_state U6)" = "$1" ]; }
ka_says() { echo "U4 $(ka_state U4), U6 $(ka_state U6)"; }
# ka_inside : keepalived has the gateway addresses on its inside interface
ka_inside() { ip -n $K -o addr show dev eth1 | grep -q " $VIP4/24 " && ip -n $K -o addr show dev eth1 | grep -q " $VIP6/64 "; }
ka_noinside() { ! ip -n $K -o addr show dev eth1 | grep -qE " ($VIP4|$VIP6)/"; }
tp_all() {
	vr_is "$S1" ${T}a0 10 ipv4 state "$1" && vr_is "$S1" ${T}a0 10 ipv6 state "$1" &&
		vr_is "$S1" ${T}a1 20 ipv4 state "$1" && vr_is "$S1" ${T}a1 20 ipv6 state "$1"
}
tp_says() { rc "$S1" show vrrp 2>&1 | head -6; }
tp_discards() { rc "$S1" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; d = json.load(sys.stdin); print(sum(x["packets"] for x in d.get("discards") or []) + d.get("rxDropped", 0))'; }
routes() { rc "$S1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
has_subnet() { local r; r=$(routes); grep -qE "^198\.51\.100\.0/24 +connected " <<<"$r" && grep -qE "^2001:db8:2::/64 +connected " <<<"$r"; }
no_subnet() { ! routes | grep -qE "^(198\.51\.100\.|2001:db8:2::)"; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
atleast() { [ "$2" -ge "$3" ] && pass "$1 ($2)" || fail "$1: [$2], want at least $3"; }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
reach() {
	expect_ping "$1: host -> server" $T-h $SRV4
	expect_ping6 "$1: host -> server, IPv6" $T-h $SRV6
	expect_ping "$1: server -> host" $T-s 198.51.100.10
	expect_ping "$1: host -> the gateway address" $T-h $VIP4
	expect_ping6 "$1: host -> the IPv6 gateway address" $T-h $VIP6
}
gw4() { innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}'; }
gw6() { innns $T-h ip -6 neigh show $VIP6 | awk '{print $5}'; }
watch() { pingloss $T-h $SRV4 "$1" "$RUNDIR/ping4.$2"; pingloss $T-h $SRV6 "$1" "$RUNDIR/ping6.$2"; W=$2; }
loss() {
	lost_pings "$RUNDIR/ping4.$W"; between "$1, pings lost of one every 20 ms" "$LOST" "$2" "$3"
	lost_pings "$RUNDIR/ping6.$W"; between "and over IPv6" "$LOST" "$2" "$3"
}
capture $T-sw lan1 "vrrp or (ip6 proto 112)" "$RUNDIR/lan1-adv.pcap"; CAPL1=$_CAP_PID
capture $T-sw lan0 "vrrp or (ip6 proto 112)" "$RUNDIR/lan0-adv.pcap"; CAPL0=$_CAP_PID

section "keepalived alone: it holds the gateway of the inside LAN"
capture $T-sw k1 "-Q in $VF" "$RUNDIR/k1a.pcap"; CAP=$_CAP_PID
ka_start
wait_for 12 ka_all MASTER && pass "keepalived is Master on the uplink" || { fail "keepalived: $(ka_says)"; tail -20 "$KLOG"; finish; exit 1; }
expect_eventually "and has put the gateway addresses on its inside interface" 3 ka_inside
sleep 1
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/k1a.pcap" >"$RUNDIR/k1a.txt"
info "what keepalived sent on the inside LAN:"; sed -E 's/^[0-9.]+ //' "$RUNDIR/k1a.txt" | sort | uniq -c | sed 's/^/      /'
n=$(grep -cE " arp $KMAC1 > ff:ff:ff:ff:ff:ff .* sender=$VIP4,$KMAC1 .* gratuitous$" "$RUNDIR/k1a.txt")
[ "$n" -ge 1 ] && pass "its gratuitous ARP for $VIP4 names its own MAC ($n)" || fail "no gratuitous ARP for $VIP4 from keepalived"
is "it sends no advertisement there" "$(grep -c " advert " "$RUNDIR/k1a.txt")" 0
reach "keepalived"
is "the host's gateway is keepalived's MAC" "$(gw4)" "$KMAC1"

section "Teraplane joins with the higher priority: both LANs move to it"
capture $T-h eth0 "$VF" "$RUNDIR/h2.pcap"; CAP=$_CAP_PID
watch 9 join
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
tp_all backup && pass "Teraplane starts as Backup on both" || fail "Teraplane at start: $(tp_says)"
no_subnet && pass "and has no route to the inside LAN" || { fail "a Backup with routes to the inside LAN"; routes | sed 's/^/      /'; }
wait_for 10 tp_all active && pass "Teraplane is Active on both LANs" || fail "Teraplane: $(tp_says)"
wait_for 3 ka_all BACKUP && pass "keepalived is Backup" || fail "keepalived: $(ka_says)"
expect_eventually "keepalived has taken the gateway addresses off its inside interface" 3 ka_noinside
has_subnet && pass "the inside subnets are connected routes of Teraplane" || { fail "no connected route"; routes | sed 's/^/      /'; }
sleep 5
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
ka_all BACKUP && tp_all active && pass "five seconds on: Teraplane Active, keepalived Backup" || fail "moved: $(ka_says); $(tp_says)"
# Up to one advertisement interval of loss is keepalived's doing, not the
# follower's: its kernel answers Teraplane's gratuitous ARP on the uplink from
# the virtual MAC it still holds for a moment (and reports its multicast
# groups from the IPv6 one), so the switch sends the server's replies back to
# keepalived until Teraplane's next advertisement, a second later. In lab 505
# the same thing happens unseen, because a keepalived Backup still routes;
# here it has just dropped its route to the inside LAN.
loss "keepalived to Teraplane" 0 60
vdump "$RUNDIR/h2.pcap" >"$RUNDIR/h2.txt"
atleast "Teraplane sent its gratuitous ARP for $VIP4 from the virtual MAC" "$(grep -cE " arp $VMAC4 > ff:ff:ff:ff:ff:ff vlan=- op=request sender=$VIP4,$VMAC4 target=$VIP4,$VMAC4 gratuitous$" "$RUNDIR/h2.txt")" 1
atleast "and its neighbor advertisement for $VIP6" "$(grep -cE " na $VMAC6 > 33:33:00:00:00:01 vlan=- $VIP6 > ff02::1 hlim=255 target=$VIP6 flags=R-O tlla=$VMAC6$" "$RUNDIR/h2.txt")" 1
is "the host's gateway moved to the virtual MAC" "$(gw4)" $VMAC4
reach "Teraplane"
is "and over IPv6" "$(gw6)" $VMAC6
is "Teraplane discarded no VRRP packet" "$(tp_discards)" 0
for c in versionMismatch intervalMismatch addressMismatch; do
	n=$(( $(vr_field "$S1" ${T}a0 10 ipv4 counters.$c | grep -E '^[0-9]+$' || echo 0) + $(vr_field "$S1" ${T}a0 10 ipv6 counters.$c | grep -E '^[0-9]+$' || echo 0) ))
	is "no $c on the uplink" "$n" 0
done
rx=$(vr_field "$S1" ${T}a0 10 ipv4 counters.advertsRx)
[ "${rx:-0}" -ge 2 ] && pass "(it did take keepalived's advertisements: $rx)" || fail "Teraplane counts [$rx] advertisements received"

section "Teraplane stops (SIGTERM): keepalived holds both LANs"
watch 4 term
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 ka_all MASTER
between "keepalived is Master, milliseconds after the signal" "$(ms_since "$T0")" 300 1600
expect_eventually "and has the gateway addresses on its inside interface" 2 ka_inside
loss "Teraplane to keepalived" 15 90
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null" && pass "Teraplane has exited" || fail "Teraplane is still running"
reach "keepalived again"
is "the host's gateway is keepalived's MAC again" "$(gw4)" "$KMAC1"

section "Teraplane starts again and preempts on both"
watch 9 back
rm -f "$S1"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
wait_for 10 tp_all active && pass "Teraplane is Active on both LANs" || fail "Teraplane: $(tp_says)"
wait_for 3 ka_all BACKUP && pass "keepalived is Backup" || fail "keepalived: $(ka_says)"
loss "keepalived to Teraplane" 0 60
reach "Teraplane again"
is "the host's gateway is the virtual MAC" "$(gw4)" $VMAC4

section "keepalived at the higher priority: Teraplane is Backup on both"
kill -TERM "$P1"; wait_for 10 bash -c "! kill -0 $P1 2>/dev/null"
wait_for 5 ka_all MASTER
rm -f "$S1"
start_teraplane "$RUNDIR/r1.low.conf" "$S1" || { fail "r1 start at priority 50"; finish; exit 1; }
P1=$LASTPID
sleep 5.5
tp_all backup && pass "Teraplane (priority 50) is Backup on both after 5.5 s" || fail "Teraplane: $(tp_says)"
ka_all MASTER && pass "keepalived is still Master" || fail "keepalived: $(ka_says)"
no_subnet && pass "Teraplane has no route to the inside LAN" || { fail "a Backup with routes to the inside LAN"; routes | sed 's/^/      /'; }
reach "keepalived, Teraplane Backup"
watch 4 kstop
sleep 1
T0=$(date +%s%N)
ka_stop
wait_for 5 tp_all active
between "keepalived stops: Teraplane is Active on both, milliseconds later (its skew time is 805)" "$(ms_since "$T0")" 700 1900
loss "keepalived to Teraplane" 30 95
has_subnet && pass "and has the inside subnets" || fail "no connected route"
reach "Teraplane alone"

section "no advertisement was ever sent on the inside LAN"
kill $CAPL0 $CAPL1 2>/dev/null; wait $CAPL0 $CAPL1 2>/dev/null
n=$(tcpdump -n -r "$RUNDIR/lan0-adv.pcap" 2>/dev/null | wc -l)
[ "$n" -ge 40 ] && pass "the uplink carried $n advertisements" || fail "the uplink carried $n advertisements: the capture does not see them"
is "the inside LAN carried none" "$(tcpdump -n -r "$RUNDIR/lan1-adv.pcap" 2>/dev/null | wc -l)" 0
grep -l "command not found" "$RUNDIR"/*.log 2>/dev/null | head -1 | grep -q . && fail "a command of the lab was not found" || pass "every command of the lab ran"

finish
