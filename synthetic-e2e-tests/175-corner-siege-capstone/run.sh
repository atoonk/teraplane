#!/usr/bin/env bash
# 175 — the round-7 finale: an edge router under a multi-vector corner-case siege. A realistic edge
# (LAN masquerade + a published static-nat server + a WAN ingress ACL) is hammered for several
# seconds with a MIX of the nasties this round explored - an ARP flood, malformed IP headers,
# broadcast pings, and a port-scan of a blocked management port - all CONCURRENTLY with legitimate
# traffic. Every corner defense must hold at once: the masquerade and published server keep working,
# the ACL stays closed on the blocked port, the router never answers a broadcast ping, no private
# address leaks, the management API stays responsive, and nothing panics.
#
#   hostL 10.0.0.10 / srv 10.0.0.20 (static 198.51.100.10) ─ e175i (nat inside) teraplane e175w (nat outside, acl) ─ wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e175
SOCK="$RUNDIR/$T.sock"

section "Topology (edge: LAN masquerade + a published static-nat server + a WAN ACL)"
nsadd $T-l; nsadd $T-srv; nsadd $T-w
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ip; _LINK+=(${T}i)
ip link set ${T}ip master ${T}br up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ip tx off rx off >/dev/null 2>&1
vlink ${T}pl  $T-l   eth0; ip link set ${T}pl  master ${T}br up
vlink ${T}ps  $T-srv eth0; ip link set ${T}ps  master ${T}br up
innns $T-l   ip addr add 10.0.0.10/24 dev eth0; innns $T-l   ip route add default via 10.0.0.1
innns $T-srv ip addr add 10.0.0.20/24 dev eth0; innns $T-srv ip route add default via 10.0.0.1
vlink ${T}w $T-w eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-w ip route add 198.51.100.0/24 via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; ingress-acl wan-in; }
}
acl {
    filter wan-in {
        term no-telnet { protocol tcp; destination-port 23; count blk-telnet; action deny; }
        default-action permit;
    }
}
nat {
    static-nat srv { internal 10.0.0.20; external 198.51.100.10; }
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-srv 10.0.0.20 80 "published-server"
http_server $T-w   203.0.113.2 80 "wan"
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-srv ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}i/address); WMAC=$(cat /sys/class/net/${T}w/address)

section "baseline: the edge works"
expect_http "LAN host -> WAN (masqueraded)"          $T-l "http://203.0.113.2/"
expect_http "WAN -> published server (static-nat)"   $T-w "http://198.51.100.10/"

section "SIEGE: ARP flood + malformed packets + broadcast pings + a blocked-port scan for ~6s"
h0=$(acl_hits "$SOCK" no-telnet)
innns $T-l ping -i0.1 -q 203.0.113.2 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")   # legit flow that must survive
# vector 1: ARP flood on the LAN
innns $T-l python3 -c "from scapy.all import *
m=get_if_hwaddr('eth0'); sendp([Ether(dst='ff:ff:ff:ff:ff:ff',src=m)/ARP(op=1,psrc='10.0.0.%d'%(50+i%40),pdst='10.0.0.%d'%(100+i%150),hwsrc=m) for i in range(1500)], iface='eth0', verbose=0)" 2>/dev/null &
V1=$!
# vector 2: malformed IP headers + broadcast pings from the WAN and LAN
innns $T-w python3 -c "from scapy.all import *
f=[Ether(dst='$WMAC')/IP(dst='198.51.100.10',chksum=0xdead)/UDP(dport=9)/Raw(b'A'*20), Ether(dst='$WMAC')/IP(version=7,dst='198.51.100.10')/UDP(dport=9)/Raw(b'B'*20), Ether(dst='$WMAC')/IP(ihl=15,dst='198.51.100.10')/Raw(b'C')]
sendp(f*400, iface='eth0', verbose=0)" 2>/dev/null &
V2=$!
innns $T-l python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(src='10.0.0.10',dst='10.0.0.255')/ICMP()*300, iface='eth0', verbose=0)" 2>/dev/null &
V3=$!
# vector 4: a scan of the blocked management port from the WAN (ACL must hold)
scanok=0; for i in $(seq 1 8); do innns $T-w nc -w1 -z 198.51.100.10 23 >/dev/null 2>&1 && scanok=$((scanok+1)); done
# poll the API during the siege
apiok=0; for i in $(seq 1 12); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.2; done
wait $V1 $V2 $V3 2>/dev/null
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
info "API responded $apiok/12 during the siege; blocked-port scan opened $scanok/8 (expect 0)"
[ "$apiok" -ge 11 ] && pass "the management API stayed responsive throughout the siege ($apiok/12)" || fail "the API stalled under siege ($apiok/12)"
[ "$scanok" -eq 0 ] && pass "the WAN ACL held: the blocked management port never opened" || fail "the blocked port opened under load ($scanok)"
[ "$(acl_hits "$SOCK" no-telnet)" -gt "${h0:-0}" ] && pass "the ACL counted the blocked-port scan" || fail "the ACL term did not fire"

section "after the siege: every defense held and the edge is intact"
expect_http "LAN host -> WAN still masquerades correctly" $T-l "http://203.0.113.2/"
expect_http "WAN -> published server still works"         $T-w "http://198.51.100.10/"
# the router still never answers a broadcast ping
CAP="$RUNDIR/bc.pcap"; capture $T-l eth0 "icmp" "$CAP"
innns $T-l python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/IP(src='10.0.0.10',dst='10.0.0.255')/ICMP(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the router still does not answer a broadcast ping (anti-smurf held)" "$CAP" "10\.0\.0\.1 > 10\.0\.0\.10: ICMP echo reply"
# no private address ever leaked to the WAN
CAP2="$RUNDIR/leak.pcap"; capture $T-w eth0 "ip" "$CAP2"
innns $T-l ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_lacks "the private LAN source never leaked to the WAN" "$CAP2" "10\.0\.0\.10 >"
expect_show "the API still serves status" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after the siege"; else pass "panics counter is zero after the whole siege"; fi
finish
