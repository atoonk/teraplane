#!/usr/bin/env bash
# 150 — the round-6 finale: a service-provider customer edge on one daemon. Two customers live on
# their own 802.1Q VLANs (router-on-a-stick), each with its own ingress policy; their IPv4 is
# masqueraded to the provider uplink while IPv6 is routed end-to-end; DSCP survives the edge; and
# customers are isolated from each other. It composes VLAN subinterfaces + per-VLAN ACL + masquerade
# + dual-stack + DSCP transparency + inter-customer isolation on one packet path - most of round 6
# meeting in a single realistic box.
#
#   custA eth0.10 100.64.10.10 / 2001:db8:a::10 ┐ trunk ─ e150t teraplane (vlan10/vlan20, nat inside)
#   custB eth0.20 100.64.20.10 / 2001:db8:b::10 ┘        e150u (nat outside, 203.0.113.1 / 2001:db8:ff::1) ─ isp
source "$(dirname "$0")/../lib/common.sh"
T=e150
SOCK="$RUNDIR/$T.sock"

section "Topology (two VLAN customers on a trunk + a provider uplink)"
nsadd $T-a; nsadd $T-b; nsadd $T-isp
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}t type veth peer name ${T}tp; _LINK+=(${T}t)
ip link set ${T}tp master ${T}br up; ip link set ${T}t up
ethtool -K ${T}t tx off rx off >/dev/null 2>&1; ethtool -K ${T}tp tx off rx off >/dev/null 2>&1
# NOTE: fields are '/'-delimited, NOT ':' — the IPv6 prefix contains colons.
for spec in "a/10/100.64.10/2001:db8:a" "b/20/100.64.20/2001:db8:b"; do
	ns=$(echo "$spec"|cut -d/ -f1); vid=$(echo "$spec"|cut -d/ -f2); v4=$(echo "$spec"|cut -d/ -f3); v6=$(echo "$spec"|cut -d/ -f4)
	vlink ${T}p$ns $T-$ns eth0; ip link set ${T}p$ns master ${T}br up
	innns $T-$ns ip link add link eth0 name eth0.$vid type vlan id $vid; innns $T-$ns ip link set eth0.$vid up
	innns $T-$ns ip addr add $v4.10/24 dev eth0.$vid; innns $T-$ns ip route add default via $v4.1
	innns $T-$ns ip -6 addr add $v6::10/64 dev eth0.$vid nodad; innns $T-$ns ip -6 route add default via $v6::1
done
vlink ${T}u $T-isp eth0
innns $T-isp ip addr add 203.0.113.2/30 dev eth0; innns $T-isp ip route add default via 203.0.113.1
innns $T-isp ip -6 addr add 2001:db8:ff::2/64 dev eth0 nodad; innns $T-isp ip -6 route add default via 2001:db8:ff::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}t {
        driver afpacket;
        vlan 10 {
            address 100.64.10.1/24;
            address 2001:db8:a::1/64;
            nat inside;
            ingress-acl custA-in;
        }
        vlan 20 {
            address 100.64.20.1/24;
            address 2001:db8:b::1/64;
            nat inside;
            ingress-acl custB-in;
        }
    }
    ${T}u {
        driver afpacket;
        address 203.0.113.1/30;
        address 2001:db8:ff::1/64;
        nat outside;
    }
}
acl {
    filter custA-in {
        term no-peer { destination 100.64.0.0/16; count a-peer; action deny; }
        term no-smtp { protocol tcp; destination-port 25; count a-smtp; action deny; }
        default-action permit;
    }
    filter custB-in {
        term no-peer { destination 100.64.0.0/16; count b-peer; action deny; }
        default-action permit;
    }
}
nat {
    masquerade cust {
        from 100.64.0.0/16;
        to 203.0.113.1;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 100.64.10.1 >/dev/null 2>&1;  innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 100.64.20.1 >/dev/null 2>&1;  innns $T-b ping6 -c1 -W1 2001:db8:b::1 >/dev/null 2>&1
innns $T-isp ping -c1 -W1 203.0.113.1 >/dev/null 2>&1; innns $T-isp ping6 -c1 -W1 2001:db8:ff::1 >/dev/null 2>&1
IMACA=$(cat /sys/class/net/${T}t/address)

section "each customer reaches the internet, IPv4 masqueraded"
http_server $T-isp 203.0.113.2 80 "isp-web"
CAP="$RUNDIR/u.pcap"; capture $T-isp eth0 "icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has  "custA egresses to the ISP as 203.0.113.1 (masqueraded)" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"
pcap_lacks "the customer's private CGNAT source never leaked"      "$CAP" "100\.64\.10\.10"
expect_http "custA (VLAN10) -> ISP web works" $T-a "http://203.0.113.2/"
expect_http "custB (VLAN20) -> ISP web works" $T-b "http://203.0.113.2/"

section "IPv6 is routed end-to-end (not NAT'd)"
expect_ping6 "custA IPv6 reachability to the ISP (dual-stack)" $T-a 2001:db8:ff::2
CAP6="$RUNDIR/u6.pcap"; capture $T-isp eth0 "icmp6" "$CAP6"
innns $T-a ping6 -c3 -i0.3 -W2 2001:db8:ff::2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "custA IPv6 keeps its real source to the ISP (no v6 NAT)" "$CAP6" "2001:db8:a::10 > 2001:db8:ff::2"

section "DSCP survives the edge (through the masquerade)"
innns $T-isp python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=3,count=1,filter='udp port 9500')
for p in pk:
    if IP in p: print('DSCP 0x%02x' % p[IP].tos)" >"$RUNDIR/d.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMACA')/Dot1Q(vlan=10)/IP(src='100.64.10.10',dst='203.0.113.2',tos=0xb8)/UDP(sport=1,dport=9500)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
grep -q "0xb8" "$RUNDIR/d.txt" && pass "the ISP saw the customer's DSCP 0xb8 preserved ($(cat "$RUNDIR/d.txt"))" || fail "DSCP not preserved ($(cat "$RUNDIR/d.txt"))"

section "per-customer policy + inter-customer isolation"
if innns $T-a nc -w2 -z 203.0.113.2 25 >/dev/null 2>&1; then fail "custA -> ISP tcp/25 should be blocked by custA-in"; else pass "custA -> ISP tcp/25 blocked (anti-spam policy)"; fi
[ "$(acl_hits "$SOCK" no-smtp)" -gt 0 ] && pass "the custA no-smtp term counted the block" || fail "no-smtp recorded no hits"
expect_noping "custA cannot reach custB directly (inter-customer isolation)" $T-a 100.64.20.10
[ "$(acl_hits "$SOCK" no-peer)" -gt 0 ] && pass "the inter-customer deny term fired" || fail "no-peer recorded no hits"

section "control plane consistency"
expect_show "show nat has the customer masquerade" "$SOCK" "cust|203.0.113.1" -- show nat
expect_show "show acl lists both customer filters" "$SOCK" "custA-in|custB-in" -- show acl
expect_show "show interfaces shows the two VLAN subifs" "$SOCK" "vlan 10|10.*vlan|100.64.10.1" -- show interfaces
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero across the whole edge"; fi
finish
