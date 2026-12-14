#!/usr/bin/env bash
# 521 - VRRP on an IRB whose gateway is not a fixed thing.
#
#      ha .11                 h .10                  hb .12
#       |                      |                      |
#   [a2  r1 bridge  a0]----- switch -----[b0  r2 bridge  b2]
#        irb.1 .2 (200)                    irb.1 .3 (100)
#        VRID 10: 192.0.2.1, 2001:db8:1::1 on both
#       a1 |                                  | b1
#      ------------- uplink LAN (VRID 20, routed ports) -------------
#                              |
#                     server 198.51.100.10
#
# The topology of 519, with the two things an operator leaves out or changes:
#   - neither bridge domain has a `mac`, and both are called bd1. The two
#     gateways still have MACs of their own, so their IPv6 advertisements come
#     from different link-local addresses and one of them is Backup;
#   - an output filter on the IRB that denies everything stops the hosts'
#     traffic and not the virtual router: it advertises and answers ARP;
#   - with no port of its bridge domain up, the virtual router is in Init;
#   - a new bridge MAC, live: the virtual router leaves and returns from the
#     new link-local address;
#   - the gateway moves to another unit, is taken away and comes back, each
#     in one commit: the virtual router follows, and none is left behind.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e521
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"
VIP4=192.0.2.1 VIP6=2001:db8:1::1
VMAC4=00:00:5e:00:01:0a VMAC6=00:00:5e:00:02:0a
SRV4=198.51.100.10 SRV6=2001:db8:2::10
VF="vrrp or (ip6 proto 112) or arp or icmp6"

section "Topology"
vrswitch $T-sw lan0 lan1
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}a1 $T-sw a1 lan1
vrport ${T}b0 $T-sw b0 lan0
vrport ${T}b1 $T-sw b1 lan1
vrhost $T-h $T-sw h0 lan0 192.0.2.10/24 $VIP4 2001:db8:1::10/64 $VIP6
vrhost $T-s $T-sw s0 lan1 $SRV4/24 198.51.100.1 $SRV6/64 2001:db8:2::1
ownhost() { # <ns> <router port> <host part>
	nsadd "$1"
	vlink "$2" "$1" eth0
	sysctl -qw "net.ipv6.conf.$2.disable_ipv6=1"; ip link set "$2" arp off
	ip netns exec "$1" ethtool -K eth0 tx off rx off >/dev/null 2>&1
	ownaddrs "$1" "$3"
}
# what a link that went down and came back has lost, as well
ownaddrs() { # <ns> <host part>
	ip -n "$1" addr replace 192.0.2.$2/24 dev eth0
	ip -n "$1" route replace default via $VIP4
	ip -n "$1" -6 addr replace 2001:db8:1::$2/64 dev eth0 nodad
	ip -n "$1" -6 route replace default via $VIP6
}
ownhost $T-ha ${T}a2 11
ownhost $T-hb ${T}b2 12
# conf <file> <name> <port letter> <host part> <priority> <irb units> <bridge domain body>
conf() {
	cat >"$1" <<CONF
system {
    hostname $2;
}
interfaces {
    ${T}${3}0 { driver afpacket; bridge-domain bd1; }
    ${T}${3}2 { driver afpacket; bridge-domain bd1; }
    ${T}${3}1 {
        driver afpacket;
        address 198.51.100.$4/24;
        address 2001:db8:2::$4/64;
        vrrp 20 { address 198.51.100.1; address 2001:db8:2::1; $5 }
    }
    irb {
        $6
    }
}
bridge-domains {
    bd1 { $7 }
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
# unit <number> <host part> <priority> [more] : an IRB unit that is the LAN's gateway
unit() { echo "unit $1 { address 192.0.2.$2/24; address 2001:db8:1::$2/64; vrrp 10 { address $VIP4; address $VIP6; $3 } ${4:-} }"; }
P200="priority 200;"
conf "$RUNDIR/r1.conf" r1 a 2 "$P200" "$(unit 1 2 "$P200")" "l3-interface irb.1;"
cp "$RUNDIR/r1.conf" "$RUNDIR/r1-boot.conf"   # a commit rewrites the file the router started from
conf "$RUNDIR/r2.conf" r2 b 3 "" "$(unit 1 3 "")" "l3-interface irb.1;"
st() { echo "$(vr_field "$1" "$2" 10 ipv4 state)/$(vr_field "$1" "$2" 10 ipv6 state)"; }
both() { [ "$(st "$1" "$2")" = "$3/$3" ]; }
became() { echo "$(vr_field "$1" irb.1 10 ipv4 counters.becameActive)/$(vr_field "$1" irb.1 10 ipv6 counters.becameActive)"; }
macport() { rc "$1" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v m="$2" '$1 == m { print $2; exit }'; }
mac_both() { [ "$(macport "$1" $VMAC4)/$(macport "$1" $VMAC6)" = "$2/$2" ]; }
# apply <file> : load and commit on r1
apply() { rc "$S1" config load "$1" >/dev/null 2>&1 && rc "$S1" commit >/dev/null 2>&1; }
# adverts <pcap> <source address> [priority] : advertisements from that address
adverts() { vdump "$1" | grep -cE " advert .* $2 > .*${3:+ prio=$3 }"; }
watch() { capture $T-h eth0 "$VF" "$1"; CAP=$_CAP_PID; }
unwatch() { sleep 0.3; kill $CAP 2>/dev/null; wait $CAP 2>/dev/null; }
pings() { local h; for h in ha h hb; do expect_ping "$1: $h -> server" $T-$h $SRV4; expect_ping6 "$1: $h -> server, IPv6" $T-$h $SRV6; done; }

section "two routers, one domain name, no MAC configured: one Active Router"
start_teraplane "$RUNDIR/r1-boot.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
expect_eventually "r1 is Active on irb.1, IPv4 and IPv6" 10 both "$S1" irb.1 active
watch "$RUNDIR/boot.pcap"
sleep 5.5   # longer than r2's Active Down Interval, 3.61 s
unwatch
LL1=$(vr_field "$S1" irb.1 10 ipv6 source); LL2=$(vr_field "$S2" irb.1 10 ipv6 source)
info "IPv6 sources: r1 $LL1, r2 $LL2"
case "$LL2" in fe80::*) ;; *) fail "r2 has no link-local source: [$LL2]" ;; esac
case "$LL1" in fe80::*) [ "$LL1" != "$LL2" ] && pass "the two gateways have link-local addresses of their own" || fail "both gateways are $LL1: they have one MAC between them" ;; *) fail "r1 has no link-local source: [$LL1]" ;; esac
[ "$(st "$S2" irb.1)" = backup/backup ] && pass "r2 is Backup in both families after 5.5 s" || fail "r2 is $(st "$S2" irb.1)"
[ "$(became "$S2")" = 0/0 ] && pass "r2 has never been Active on irb.1" || fail "r2 became Active $(became "$S2") times (IPv4/IPv6)"
[ "$(vr_field "$S2" irb.1 10 ipv6 active.address)" = "$LL1" ] && pass "r2 names r1's link-local address as the IPv6 Active Router" || fail "r2's IPv6 Active Router: [$(vr_field "$S2" irb.1 10 ipv6 active.address)]"
n=$(adverts "$RUNDIR/boot.pcap" "$LL1" 200); m=$(adverts "$RUNDIR/boot.pcap" "$LL2")
[ "$n" -ge 5 ] && [ "$m" = 0 ] && pass "on the wire: $n IPv6 advertisements from r1, none from r2" || fail "IPv6 advertisements: $n from r1, $m from r2"
mac_both "$S2" ${T}b0 && pass "r2 has both virtual MACs on its port toward r1" || fail "r2 has them on [$(macport "$S2" $VMAC4)/$(macport "$S2" $VMAC6)]"
pings "through r1"

section "an output filter on the IRB that denies everything"
conf "$RUNDIR/r1-deny.conf" r1 a 2 "$P200" "$(unit 1 2 "$P200" "egress-acl nothing-out;")" "l3-interface irb.1;"
B0=$(became "$S2")
expect_ok "commit on r1: egress-acl nothing-out on irb.1" apply "$RUNDIR/r1-deny.conf"
innns $T-h ip neigh flush dev eth0
watch "$RUNDIR/deny.pcap"
capture $T-s eth0 "icmp or icmp6" "$RUNDIR/deny-s.pcap"; CS=$_CAP_PID
expect_noping "the filter is in force: h gets no answer from the server" $T-h $SRV4
expect_noping6 "nor over IPv6" $T-h $SRV6
# the direction: what h sends is routed out and arrives, it is the answer
# that is stopped on its way into the domain. A filter that worked on what
# comes in from the domain would fail the two pings above just the same.
expect_noping "nor does the server reach h" $T-s 192.0.2.10
expect_noping6 "nor over IPv6" $T-s 2001:db8:1::10
sleep 0.3; kill $CS 2>/dev/null; wait $CS 2>/dev/null
q4=$(tcpdump -nr "$RUNDIR/deny-s.pcap" "icmp[icmptype] = icmp-echo and src 192.0.2.10 and dst $SRV4" 2>/dev/null | wc -l)
q6=$(tcpdump -nr "$RUNDIR/deny-s.pcap" "icmp6 and ip6[40] = 128 and src 2001:db8:1::10 and dst $SRV6" 2>/dev/null | wc -l)
[ "$q4" -ge 1 ] && [ "$q6" -ge 1 ] && pass "h's requests reached the server ($q4 IPv4, $q6 IPv6): it is the way into the domain that is closed" || fail "requests from h at the server: $q4 IPv4, $q6 IPv6"
a4=$(tcpdump -nr "$RUNDIR/deny-s.pcap" "icmp[icmptype] = icmp-echoreply and src $SRV4 and dst 192.0.2.10" 2>/dev/null | wc -l)
[ "$a4" -ge 1 ] && pass "and the server answered them ($a4)" || fail "the server sent no answer: the lab's pings say nothing about the filter"
sleep 4
unwatch
r4=$(tcpdump -nr "$RUNDIR/deny.pcap" 2>/dev/null | wc -l); [ "$r4" -ge 1 ] || fail "the capture at h is empty"
n=$(adverts "$RUNDIR/deny.pcap" 192.0.2.2 200); m=$(adverts "$RUNDIR/deny.pcap" "$LL1" 200)
[ "$n" -ge 3 ] && [ "$m" -ge 3 ] && pass "r1 still advertises through it ($n IPv4, $m IPv6)" || fail "advertisements through the filter: $n IPv4, $m IPv6"
both "$S1" irb.1 active && [ "$(became "$S2")" = "$B0" ] && pass "r1 is Active and r2 did not take over" || fail "r1 $(st "$S1" irb.1), r2 became Active $(became "$S2") times, was $B0"
[ "$(innns $T-h ip -4 neigh show $VIP4 | awk '{print $5}')" = $VMAC4 ] && pass "and r1 answered h's ARP for $VIP4 from the virtual MAC" || fail "h's neighbor entry: [$(innns $T-h ip -4 neigh show $VIP4)]"
# the filter is for what r1 routes into the domain, not for the gateway's own
# neighbor discovery and answers: without those no host behind it has IPv6
expect_ping6 "h -> $VIP6 under the filter: the gateway's own answer" $T-h $VIP6
[ "$(innns $T-h ip -6 neigh show $VIP6 | awk '{print $5}')" = $VMAC6 ] && pass "and its neighbor advertisement for $VIP6, from the virtual MAC" || fail "h's IPv6 neighbor entry: [$(innns $T-h ip -6 neigh show $VIP6)]"
expect_ping "h -> $VIP4 under the filter" $T-h $VIP4
expect_ok "commit on r1: the filter is gone" apply "$RUNDIR/r1.conf"
pings "the filter gone"

section "no port of r1's bridge domain is up"
B0=$(became "$S2")
ip -n $T-sw link set a0 down; ip -n $T-ha link set eth0 down
expect_eventually "r1's virtual router on irb.1 is in Init" 5 both "$S1" irb.1 init
expect_show "show vrrp says why" "$S1" "irb\.1 +10 +ipv4 +init \(link down\)" -- show vrrp
grep -q "no port of its bridge domain is up" "$S1.log" && pass "and the log names the bridge domain's ports" || fail "the log does not say why: $(grep -c 'vrrp state' "$S1.log") state lines"
expect_eventually "r2 is Active on irb.1" 6 both "$S2" irb.1 active
expect_ping "h -> the virtual address, at r2" $T-h $VIP4
ip -n $T-sw link set a0 up; ip -n $T-ha link set eth0 up; ownaddrs $T-ha 11
expect_eventually "the ports are back: r1 is Active again" 12 both "$S1" irb.1 active
expect_eventually "and r2 is Backup" 4 both "$S2" irb.1 backup
pings "after the ports returned"

section "a new bridge MAC, live"
conf "$RUNDIR/r1-mac.conf" r1 a 2 "$P200" "$(unit 1 2 "$P200")" "l3-interface irb.1; mac 02:00:00:05:21:77;"
NEW=fe80::ff:fe05:2177
watch "$RUNDIR/mac.pcap"
sleep 1.2
expect_ok "commit on r1: mac 02:00:00:05:21:77" apply "$RUNDIR/r1-mac.conf"
expect_eventually "r1 is Active again" 8 both "$S1" irb.1 active
sleep 2.5
unwatch
[ "$(vr_field "$S1" irb.1 10 ipv6 source)" = $NEW ] && pass "r1's IPv6 virtual router sends from $NEW" || fail "r1's IPv6 source is [$(vr_field "$S1" irb.1 10 ipv6 source)], want $NEW"
vdump "$RUNDIR/mac.pcap" | grep " advert " >"$RUNDIR/mac.txt"
o=$(grep -c " $LL1 > .* prio=200 " "$RUNDIR/mac.txt"); z=$(grep -c " $LL1 > .* prio=0 " "$RUNDIR/mac.txt")
[ "$o" -ge 1 ] && [ "$z" = 1 ] && pass "on the wire: the old address advertised ($o), then left with one advertisement at priority 0" || fail "from $LL1: $o at priority 200, $z at priority 0 (want 1)"
late=$(awk -v ll=" $LL1 " '/prio=0 /{z = 1; next} z && index($0, ll) {n++} END { print n + 0 }' "$RUNDIR/mac.txt")
n=$(grep -c " $NEW > .* prio=200 " "$RUNDIR/mac.txt")
[ "$n" -ge 2 ] && [ "$late" = 0 ] && pass "then $n from $NEW, and nothing more from the old address" || fail "$n advertisements from $NEW, $late from the old address after it left"
expect_eventually "r2 is Backup and names $NEW as the Active Router" 4 vr_is "$S2" irb.1 10 ipv6 active.address $NEW
pings "under the new MAC"

section "the gateway moves to another unit, with its virtual router"
conf "$RUNDIR/r1-stray.conf" r1 a 2 "$P200" "$(unit 1 2 "$P200") unit 2 { address 203.0.113.2/24; }" "l3-interface irb.2; mac 02:00:00:05:21:77;"
out=$(rc "$S1" config load "$RUNDIR/r1-stray.conf" 2>&1 && rc "$S1" commit 2>&1); r=$?
info "$(echo "$out" | grep -i vrrp | head -1)"
[ $r != 0 ] && echo "$out" | grep -q "irb unit 1: vrrp needs a bridge domain whose l3-interface is irb.1" && pass "refused: the gateway moves and leaves vrrp 10 on a unit with no bridge domain" || fail "the commit that strands vrrp 10: exit $r, [$(echo "$out" | tail -2)]"
rc "$S1" discard >/dev/null 2>&1
both "$S1" irb.1 active && pass "r1 is as it was" || fail "after the refused commit r1 is $(st "$S1" irb.1)"
conf "$RUNDIR/r1-unit2.conf" r1 a 2 "$P200" "$(unit 2 2 "$P200")" "l3-interface irb.2; mac 02:00:00:05:21:77;"
expect_ok "commit on r1: the same gateway as irb.2" apply "$RUNDIR/r1-unit2.conf"
expect_eventually "r1 is Active on irb.2" 8 both "$S1" irb.2 active
rc "$S1" show vrrp >/dev/null 2>&1 || fail "show vrrp failed on r1: the next check says nothing"
[ -z "$(vr_field "$S1" irb.1 10 ipv4 state)$(vr_field "$S1" irb.1 10 ipv6 state)" ] && pass "and has no virtual router on irb.1" || fail "r1 still has one on irb.1: $(st "$S1" irb.1)"
expect_eventually "both virtual MACs are on irb.2" 3 mac_both "$S1" irb.2
expect_eventually "r2 is Backup" 4 both "$S2" irb.1 backup
pings "through irb.2"

section "the gateway is taken away, and comes back"
conf "$RUNDIR/r1-none.conf" r1 a 2 "$P200" "unit 2 { }" "mac 02:00:00:05:21:77;"
expect_ok "commit on r1: no l3-interface, no vrrp 10" apply "$RUNDIR/r1-none.conf"
expect_eventually "r2 took over" 6 both "$S2" irb.1 active
v=$(rc "$S1" show vrrp 2>&1) || fail "show vrrp failed on r1: the next check says nothing"
echo "$v" | grep -q "^${T}a1 " && ! echo "$v" | grep -q "^irb\." && pass "r1 has its uplink's virtual router and none on an IRB" || fail "r1: $(rc "$S1" show vrrp 2>&1 | head -5)"
watch "$RUNDIR/none.pcap"
sleep 4
unwatch
n=$(adverts "$RUNDIR/none.pcap" 192.0.2.3 100); m=$(vdump "$RUNDIR/none.pcap" | grep " advert " | grep -vcE " (192\.0\.2\.3|$LL2) > ")
[ "$n" -ge 3 ] && [ "$m" = 0 ] && pass "on the wire: r2 advertises ($n), and nothing else does" || { fail "$n advertisements from r2, $m from anything else"; vdump "$RUNDIR/none.pcap" | grep " advert " | grep -vE " (192\.0\.2\.3|$LL2) > " | head -3; }
expect_eventually "r1's bridge has both virtual MACs on its port toward r2" 4 mac_both "$S1" ${T}a0
# r1 is still the Active Router of the uplink and has no route to the LAN now,
# so it is the virtual address the hosts are asked for, not the server
for h in ha h hb; do expect_ping "r1 only a switch: $h -> $VIP4, at r2" $T-$h $VIP4; expect_ping6 "r1 only a switch: $h -> $VIP6, at r2" $T-$h $VIP6; done
expect_ok "commit on r1: the gateway and its virtual router again, on irb.1" apply "$RUNDIR/r1-mac.conf"
expect_eventually "r1 is Active on irb.1" 8 both "$S1" irb.1 active
expect_eventually "with both virtual MACs on its IRB" 3 mac_both "$S1" irb.1
expect_eventually "r2 is Backup again" 4 both "$S2" irb.1 backup
expect_eventually "with the virtual MACs on its port toward r1" 4 mac_both "$S2" ${T}b0
pings "through irb.1 again"

for s in "$S1" "$S2"; do
	c=$(rc "$s" show counters 2>/dev/null) || { fail "show counters failed on $s"; continue; }
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
done
finish
