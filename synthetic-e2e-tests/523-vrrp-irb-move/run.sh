#!/usr/bin/env bash
# 523 - an IRB with a virtual router moves, and what must move with it.
#
#        ha .11        hb .12          hv (VLAN 30, then VLAN 40)
#         |              |               |
#        a0             a2              a3
#     [ bd1 ]        [ bd2 ]         [ bd3 ]
#      irb.1 .2, VRID 10: 192.0.2.1    irb.3 203.0.113.2
#      output filter: deny everything
#                  r1
#               a1 | 198.51.100.2
#                server .10
#
# One router, two commits:
#   - irb.1 is the gateway of bd1 and has an output filter that lets nothing
#     into the LAN. One commit makes it the gateway of bd2 instead. The filter
#     goes with it: the server reaches no host behind bd2 either, until a
#     commit takes the filter away;
#   - bd3 has one port, VLAN 30 of a trunk. One commit takes that VLAN out,
#     puts VLAN 40 in and makes irb.3 the owner of a virtual router. An owner
#     announces itself the moment it starts: nothing of it may be seen on
#     VLAN 30, which is no LAN of this gateway any more.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-150}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e523
S1="$RUNDIR/$T-1.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1
SRV4=198.51.100.10 SRV6=2001:db8:2::10
OWN=203.0.113.2 OWNMAC=00:00:5e:00:01:1e
VF="vrrp or arp or (vlan and (vrrp or arp))"

section "Topology"
rport() { # <rootif> <ns>
	nsadd "$2"
	vlink "$1" "$2" eth0
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"; ip link set "$1" arp off
	ip netns exec "$2" ethtool -K eth0 tx off rx off rxvlan off txvlan off >/dev/null 2>&1
}
lanhost() { # <ns> <host part>
	ip -n "$1" addr add 192.0.2.$2/24 dev eth0
	ip -n "$1" route add default via $VIP4
	ip -n "$1" -6 addr add 2001:db8:1::$2/64 dev eth0 nodad
	ip -n "$1" -6 route add default via $VIP6
}
rport ${T}a0 $T-ha; lanhost $T-ha 11
rport ${T}a2 $T-hb; lanhost $T-hb 12
rport ${T}a3 $T-hv
for v in 30 40; do ip -n $T-hv link add link eth0 name eth0.$v type vlan id $v; ip -n $T-hv link set eth0.$v up; done
ip -n $T-hv addr add 203.0.113.10/24 dev eth0.30
rport ${T}a1 $T-s
ip -n $T-s addr add $SRV4/24 dev eth0
ip -n $T-s route add default via 198.51.100.2
ip -n $T-s -6 addr add $SRV6/64 dev eth0 nodad
ip -n $T-s -6 route add default via 2001:db8:2::2

# conf <file> <bd1 body> <bd2 body> <irb.1 filter> <a3 vlan> <irb.3 more>
conf() {
	cat >"$1" <<CONF
system {
    hostname r1;
}
interfaces {
    ${T}a0 { driver afpacket; bridge-domain bd1; }
    ${T}a1 { driver afpacket; address 198.51.100.2/24; address 2001:db8:2::2/64; }
    ${T}a2 { driver afpacket; bridge-domain bd2; }
    ${T}a3 { driver afpacket; vlan $5 { bridge-domain bd3; } }
    irb {
        unit 1 {
            address 192.0.2.2/24;
            address 2001:db8:1::2/64;
            vrrp 10 { address $VIP4; address $VIP6; priority 200; }
            $4
        }
        unit 3 { address $OWN/24; $6 }
    }
}
bridge-domains {
    bd1 { $2 }
    bd2 { $3 }
    bd3 { l3-interface irb.3; }
}
acl {
    filter nothing-out {
        default-action deny;
    }
}
routing {
    table main {
    }
}
CONF
}
F="egress-acl nothing-out;"
conf "$RUNDIR/boot.conf" "l3-interface irb.1;" "" "$F" 30 ""
cp "$RUNDIR/boot.conf" "$RUNDIR/r1.conf"   # a commit rewrites the file the router started from
conf "$RUNDIR/moved.conf" "" "l3-interface irb.1;" "$F" 30 ""
conf "$RUNDIR/open.conf" "" "l3-interface irb.1;" "" 30 ""
conf "$RUNDIR/swap.conf" "" "l3-interface irb.1;" "" 40 "vrrp 30 { address $OWN; }"
st() { echo "$(vr_field "$S1" irb.1 10 ipv4 state)/$(vr_field "$S1" irb.1 10 ipv6 state)"; }
both() { [ "$(st)" = "$1/$1" ]; }
apply() { rc "$S1" config load "$1" >/dev/null 2>&1 && rc "$S1" commit >/dev/null 2>&1; }
# closed <ns of the host> <its host part> <pcap> : the server reaches that host
# in neither family, and its requests are not seen there at all
closed() {
	capture "$1" eth0 "icmp or icmp6" "$3"; local c=$_CAP_PID
	expect_noping "the server gets no answer from 192.0.2.$2" $T-s 192.0.2.$2
	expect_noping6 "nor from 2001:db8:1::$2" $T-s 2001:db8:1::$2
	sleep 0.3; kill $c 2>/dev/null; wait $c 2>/dev/null
	local n; n=$(tcpdump -nr "$3" "src $SRV4 or src $SRV6" 2>/dev/null | wc -l)
	[ "$n" = 0 ] && pass "and nothing from the server arrived there" || fail "$n packets from the server came through the filter"
}

section "irb.1, the gateway of bd1, lets nothing into its LAN"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
expect_eventually "r1 is Active on irb.1, IPv4 and IPv6" 10 both active
expect_ping "ha -> $VIP4: the gateway's own answer" $T-ha $VIP4
expect_ping6 "ha -> $VIP6" $T-ha $VIP6
closed $T-ha 11 "$RUNDIR/ha.pcap"

section "one commit: irb.1 is the gateway of bd2, with the same filter"
expect_ok "commit: l3-interface irb.1 moves from bd1 to bd2" apply "$RUNDIR/moved.conf"
expect_eventually "r1 is Active on irb.1 again" 10 both active
# the host has resolved the gateway and the gateway the host, so that a
# packet from the server is one the router could deliver
expect_ping "hb -> $VIP4, behind bd2" $T-hb $VIP4
expect_ping6 "hb -> $VIP6" $T-hb $VIP6
expect_ping "hb -> the router's own address" $T-hb 192.0.2.2
closed $T-hb 12 "$RUNDIR/hb.pcap"
expect_noping "ha, left behind in bd1, has no gateway" $T-ha $VIP4
expect_ok "commit: the filter is gone" apply "$RUNDIR/open.conf"
expect_ping "the server reaches hb now: it was the filter" $T-s 192.0.2.12
expect_ping6 "and over IPv6" $T-s 2001:db8:1::12
expect_ok "commit: the filter again" apply "$RUNDIR/moved.conf"
closed $T-hb 12 "$RUNDIR/hb2.pcap"
expect_ok "commit: and gone" apply "$RUNDIR/open.conf"
expect_ping "the server reaches hb" $T-s 192.0.2.12

section "one commit: VLAN 30 leaves bd3, VLAN 40 joins, and irb.3 owns a virtual router"
expect_ping "hv, on VLAN 30 -> $OWN" $T-hv $OWN
capture $T-hv eth0 "$VF" "$RUNDIR/hv.pcap"; CAP=$_CAP_PID
sleep 0.5
expect_ok "commit" apply "$RUNDIR/swap.conf"
expect_eventually "irb.3 is Active for $OWN, which it owns" 10 vr_is "$S1" irb.3 30 ipv4 state active
[ "$(vr_field "$S1" irb.3 30 ipv4 priority)" = 255 ] && pass "at priority 255" || fail "its priority: [$(vr_field "$S1" irb.3 30 ipv4 priority)]"
sleep 3.5
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
vdump "$RUNDIR/hv.pcap" $OWNMAC >"$RUNDIR/hv.txt"
n40=$(grep -c " advert .* vlan=40 .* prio=255 " "$RUNDIR/hv.txt"); n30=$(grep -c "vlan=30" "$RUNDIR/hv.txt"); nall=$(wc -l <"$RUNDIR/hv.txt")
[ "$n40" -ge 3 ] && pass "on VLAN 40 the owner advertises ($n40)" || { fail "advertisements on VLAN 40: $n40"; head -3 "$RUNDIR/hv.txt"; }
[ "$n30" = 0 ] && pass "and nothing from the virtual MAC was sent into VLAN 30 ($nall frames from it in all)" || { fail "$n30 frames from the virtual MAC on VLAN 30, the LAN that left"; grep "vlan=30" "$RUNDIR/hv.txt" | head -3; }
ip -n $T-hv addr del 203.0.113.10/24 dev eth0.30; ip -n $T-hv addr add 203.0.113.10/24 dev eth0.40
expect_ping "hv, on VLAN 40 -> $OWN" $T-hv $OWN
[ "$(ip -n $T-hv -4 neigh show $OWN | awk '{ for (i = 1; i < NF; i++) if ($i == "lladdr") print $(i + 1) }')" = $OWNMAC ] && pass "answered from the virtual MAC" || fail "hv's neighbor entry: [$(ip -n $T-hv -4 neigh show $OWN)]"
both active && pass "irb.1 was Active throughout" || fail "irb.1: $(st)"

c=$(rc "$S1" show counters 2>/dev/null) || fail "show counters failed"
if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
