#!/usr/bin/env bash
# 522 - VRRP on an IRB while the ports of its bridge domain change.
#
#        ha .11          h .10 (VLAN 30)        hc
#         |                  |                   |
#        a2                a0.30                a3
#     [ ------- bd1 ------- ]                [ bd2 ]
#        irb.1 .2, VRID 10: 192.0.2.1,        irb.2
#        2001:db8:1::1, track irb.2
#                  r1
#               a1 | 198.51.100.2
#                server .10
#
# One router, and commits an operator makes on a working gateway:
#   - a port is added to the router, one that sorts before the others. The
#     gateway MAC the hosts have learned stays what it was;
#   - a VLAN of that port joins the bridge domain. The IRB is up while any
#     port of the domain is, and the new one counts at once: the other port
#     goes down and the virtual router stays Active;
#   - the VLAN leaves the domain again, and the virtual router is in Init:
#     the port that is up is no longer one of its own;
#   - the virtual router tracks irb.2, an IRB, which is down when the last
#     port of its bridge domain is;
#   - a bridge `mac` in the range of the virtual router MACs is refused.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-180}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e522
S1="$RUNDIR/$T-1.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or (vlan and (vrrp or (ip6 proto 112)))"

section "Topology"
# rport <rootif> <ns> : a router port and the namespace at its other end
rport() {
	nsadd "$2"
	vlink "$1" "$2" eth0
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"; ip link set "$1" arp off
	ip netns exec "$2" ethtool -K eth0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
}
# addrs <ns> <device> <host part> : what a link that went down has lost, as well
addrs() {
	ip -n "$1" addr replace 192.0.2.$3/24 dev "$2"
	ip -n "$1" route replace default via $VIP4
	ip -n "$1" -6 addr replace 2001:db8:1::$3/64 dev "$2" nodad
	ip -n "$1" -6 route replace default via $VIP6
}
rport ${T}a0 $T-h
ip -n $T-h link add link eth0 name eth0.30 type vlan id 30
ip -n $T-h link set eth0.30 up
addrs $T-h eth0.30 10
rport ${T}a2 $T-ha
addrs $T-ha eth0 11
rport ${T}a3 $T-hc
rport ${T}a1 $T-s
ip -n $T-s addr add $SRV4/24 dev eth0
ip -n $T-s route add default via 198.51.100.2
ip -n $T-s -6 addr add $SRV6/64 dev eth0 nodad
ip -n $T-s -6 route add default via 2001:db8:2::2

# conf <file> <a0 stanza> <bd1 body>
conf() {
	cat >"$1" <<CONF
system {
    hostname r1;
}
interfaces {
    $2
    ${T}a1 { driver afpacket; address 198.51.100.2/24; address 2001:db8:2::2/64; }
    ${T}a2 { driver afpacket; bridge-domain bd1; }
    ${T}a3 { driver afpacket; bridge-domain bd2; }
    irb {
        unit 1 {
            address 192.0.2.2/24;
            address 2001:db8:1::2/64;
            vrrp 10 { address $VIP4; address $VIP6; priority 200; track irb.2; }
        }
        unit 2 { address 203.0.113.2/24; }
    }
}
bridge-domains {
    bd1 { l3-interface irb.1; $3 }
    bd2 { l3-interface irb.2; }
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/boot.conf" "" ""
cp "$RUNDIR/boot.conf" "$RUNDIR/r1.conf"   # a commit rewrites the file the router started from
conf "$RUNDIR/port.conf" "${T}a0 { driver afpacket; }" ""
conf "$RUNDIR/vlan.conf" "${T}a0 { driver afpacket; vlan 30 { bridge-domain bd1; } }" ""
conf "$RUNDIR/vrmac.conf" "${T}a0 { driver afpacket; }" "mac 00:00:5e:00:01:63;"
st() { echo "$(vr_field "$S1" irb.1 10 ipv4 state)/$(vr_field "$S1" irb.1 10 ipv6 state)"; }
both() { [ "$(st)" = "$1/$1" ]; }
apply() { rc "$S1" config load "$1" >/dev/null 2>&1 && rc "$S1" commit >/dev/null 2>&1; }
# gwmac <ns> : the MAC the host has for the router's own address, asked afresh
gwmac() {
	ip -n "$1" neigh flush dev eth0 >/dev/null 2>&1
	innns "$1" ping -c2 -i0.2 -W1 192.0.2.2 >/dev/null 2>&1
	ip -n "$1" -4 neigh show 192.0.2.2 | awk '{ for (i = 1; i < NF; i++) if ($i == "lladdr") print $(i + 1) }'
}
down() { ip -n "$1" link set eth0 down; }
up() { ip -n "$1" link set eth0 up; }

section "the gateway of bd1, with one port"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
expect_eventually "r1 is Active on irb.1, IPv4 and IPv6" 10 both active
expect_ping "ha -> server through $VIP4" $T-ha $SRV4
expect_ping6 "ha -> server through $VIP6" $T-ha $SRV6
M1=$(gwmac $T-ha); L1=$(vr_field "$S1" irb.1 10 ipv6 source)
info "gateway MAC $M1, IPv6 source $L1"
case "$M1" in 02:b1:*) pass "the gateway has a MAC made for this router" ;; *) fail "the gateway MAC ha has: [$M1]" ;; esac

section "a port is added that sorts before the others: the gateway MAC stays"
expect_ok "commit: ${T}a0" apply "$RUNDIR/port.conf"
expect_eventually "r1 is Active again" 15 both active
M2=$(gwmac $T-ha); L2=$(vr_field "$S1" irb.1 10 ipv6 source)
[ -n "$M1" ] && [ "$M2" = "$M1" ] && pass "ha finds the gateway at the same MAC" || fail "the gateway MAC went from [$M1] to [$M2]"
[ -n "$L1" ] && [ "$L2" = "$L1" ] && pass "and the IPv6 virtual router sends from the same address" || fail "the IPv6 source went from [$L1] to [$L2]"
expect_ping "ha -> server" $T-ha $SRV4

section "VLAN 30 of the new port joins the domain"
expect_ok "commit: ${T}a0 vlan 30 in bd1" apply "$RUNDIR/vlan.conf"
expect_eventually "r1 is Active" 15 both active
capture $T-h eth0 "$VF" "$RUNDIR/h.pcap"; CAP=$_CAP_PID
expect_ping "h, on VLAN 30 -> server through $VIP4" $T-h $SRV4
expect_ping6 "h -> server through $VIP6" $T-h $SRV6
sleep 3.5
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/h.pcap" | grep " advert " >"$RUNDIR/h.txt"
n4=$(grep -c " advert $VMAC4 > 01:00:5e:00:00:12 vlan=30 192.0.2.2 > .* prio=200 " "$RUNDIR/h.txt")
n6=$(grep -c " advert $VMAC6 > 33:33:00:00:00:12 vlan=30 $L1 > .* prio=200 " "$RUNDIR/h.txt")
nall=$(wc -l <"$RUNDIR/h.txt")
[ "$n4" -ge 3 ] && [ "$n6" -ge 3 ] && pass "h sees the advertisements tagged 30 ($n4 IPv4, $n6 IPv6)" || fail "advertisements on VLAN 30: $n4 IPv4, $n6 IPv6"
[ "$nall" = $((n4 + n6)) ] && pass "and none without the tag" || { fail "$((nall - n4 - n6)) in another form"; grep -v "vlan=30" "$RUNDIR/h.txt" | head -3; }
became() { echo "$(vr_field "$S1" irb.1 10 ipv4 counters.becameActive)/$(vr_field "$S1" irb.1 10 ipv6 counters.becameActive)"; }
B0=$(became)
capture $T-h eth0 "$VF" "$RUNDIR/h-down.pcap"; CAP=$_CAP_PID
sleep 1.2
down $T-ha
sleep 4.5
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
case "$B0" in [0-9]*/[0-9]*) ;; *) fail "no becameActive counters to compare: [$B0]" ;; esac
both active && [ "$(became)" = "$B0" ] &&
	pass "the first port goes down: r1 stays Active in both families, the VLAN is a port of the domain too" || fail "with ${T}a2 down and ${T}a0.30 up: $(st), became Active $(became) times, was $B0"
# a router that fell to Init and was Active again inside those seconds would
# pass the state check; on the wire it leaves a hole of three seconds
vdump "$RUNDIR/h-down.pcap" | grep " advert " >"$RUNDIR/h-down.txt"
for fam in "IPv4: 192.0.2.2 > " "IPv6: $L1 > "; do
	grep -F "${fam#*:}" "$RUNDIR/h-down.txt" >"$RUNDIR/h-down.fam"
	n=$(wc -l <"$RUNDIR/h-down.fam")
	late=$(awk 'NR > 1 && $1 - last > 1.5 { n++ } { last = $1 } END { print n + 0 }' "$RUNDIR/h-down.fam")
	low=$(grep -vc " prio=200 " "$RUNDIR/h-down.fam")
	[ "$n" -ge 5 ] && [ "$late" = 0 ] && [ "$low" = 0 ] && pass "  ${fam%%:*} on the wire across it: $n advertisements, one a second, none missing" || fail "  ${fam%%:*} across the port going down: $n advertisements, $late gaps over 1.5 s, $low not at priority 200"
done
expect_ping "h -> server" $T-h $SRV4
expect_ping6 "h -> server, IPv6" $T-h $SRV6

section "the VLAN leaves the domain: no port of it is up"
expect_ok "commit: ${T}a0 without vlan 30" apply "$RUNDIR/port.conf"
expect_eventually "r1's virtual router is in Init" 15 both init
expect_show "show vrrp says why" "$S1" "irb\.1 +10 +ipv4 +init \(link down\)" -- show vrrp
grep -q "no port of its bridge domain is up" "$S1.log" && pass "and the log names the bridge domain's ports" || fail "the log does not say why"
sleep 3
both init && pass "three seconds on, still Init: ${T}a0 is up and is no port of bd1" || fail "r1 is $(st)"
up $T-ha; addrs $T-ha eth0 11
expect_eventually "${T}a2 is back: r1 is Active" 12 both active
expect_ping "ha -> server" $T-ha $SRV4

section "track irb.2: the other IRB loses its only port"
down $T-hc
expect_eventually "r1's virtual router is in Init" 6 both init
grep -q "tracked interface irb.2 is down" "$S1.log" && pass "the log says irb.2 is down" || fail "the log does not name irb.2: $(grep 'vrrp state' "$S1.log" | tail -2)"
expect_noping "ha gets no answer from $VIP4" $T-ha $VIP4
up $T-hc
expect_eventually "the port is back: r1 is Active" 12 both active
expect_ping "ha -> server" $T-ha $SRV4

section "a bridge mac in the range of the virtual router MACs"
out=$(rc "$S1" config load "$RUNDIR/vrmac.conf" 2>&1 && rc "$S1" commit 2>&1); r=$?
info "$(echo "$out" | grep -i "virtual router" | head -1)"
[ $r != 0 ] && echo "$out" | grep -q "bridge domain bd1 has mac 00:00:5e:00:01:63, which is in the range of the virtual router MACs" &&
	pass "refused, and the message says which domain and why" || fail "exit $r: [$(echo "$out" | tail -2)]"
rc "$S1" discard >/dev/null 2>&1
both active && [ "$(gwmac $T-ha)" = "$M1" ] && pass "r1 is as it was, the gateway at $M1" || fail "after the refused commit: $(st), gateway at [$(gwmac $T-ha)]"

c=$(rc "$S1" show counters 2>/dev/null) || fail "show counters failed"
if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
