#!/usr/bin/env bash
# 151 — ARP corner cases beyond the basics (scenario 91 covered own-address reply, requester
# learning, gratuitous update, no-reply-for-unowned). Two subtle ones here:
#   - an ARP PROBE (sender-protocol-address 0.0.0.0, RFC 5227) for the router's own address is
#     ANSWERED (the router defends its address) but the 0.0.0.0 sender is NOT learned into the
#     neighbor table (you never install a neighbor for the unspecified address).
#   - teraplane does NOT do PROXY ARP: an ARP request for an off-subnet address the router merely has a
#     ROUTE to is not answered (a proxy-ARP router would reply with its own MAC). A subnet-broadcast
#     target is not answered either.
#
#   hostA 10.0.0.10 ─ e151a teraplane e151b ─ hostB 10.9.0.2 (route 10.20.0.0/24 -> 10.9.0.2)
source "$(dirname "$0")/../lib/common.sh"
T=e151
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
routing {
    table main {
        route 10.20.0.0/24 {
            next-hop 10.9.0.2;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
RMAC=$(cat /sys/class/net/${T}a/address)

section "an ARP PROBE (spa 0.0.0.0) for the router's own address is ANSWERED"
CAP="$RUNDIR/probe.pcap"; capture $T-a eth0 "arp" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(op=1,psrc='0.0.0.0',pdst='10.0.0.1',hwsrc=get_if_hwaddr('eth0')), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the router defended 10.0.0.1 with an ARP reply" "$CAP" "is-at $RMAC"

section "...but the 0.0.0.0 probe sender is NOT learned as a neighbor"
expect_noshow "no 0.0.0.0 neighbor was installed" "$SOCK" "0.0.0.0" -- show neighbors

section "teraplane does NOT proxy-ARP for an off-subnet address it only has a ROUTE to"
CAP2="$RUNDIR/proxy.pcap"; capture $T-a eth0 "arp" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(op=1,psrc='10.0.0.10',pdst='10.20.0.10',hwsrc=get_if_hwaddr('eth0')), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no proxy-ARP reply for the routed-but-off-subnet 10.20.0.10" "$CAP2" "10\.20\.0\.10 is-at"
# hostA still reaches 10.20.0.10 the correct way: via its default gateway (routed), not proxy-ARP
expect_ping "hostA reaches 10.20.0.10 through the gateway (routing, not proxy-ARP)" $T-a 10.20.0.10

section "an ARP request for the subnet broadcast address is not answered"
CAP3="$RUNDIR/bc.pcap"; capture $T-a eth0 "arp" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(op=1,psrc='10.0.0.10',pdst='10.0.0.255',hwsrc=get_if_hwaddr('eth0')), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no ARP reply for the subnet-broadcast target 10.0.0.255" "$CAP3" "10\.0\.0\.255 is-at"

section "sanity"
expect_ping "normal forwarding still works" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
