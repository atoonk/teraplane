#!/usr/bin/env bash
# 17 — layer-2 switching depth on a pure bridge domain (three members, no BVI):
# reachability, MAC learning, broadcast + unknown-unicast flooding, split-horizon
# (a bridge never forwards a known unicast back toward other ports / to the source),
# gratuitous ARP propagation, and QinQ robustness (a double-tagged frame must not
# crash the switch).
#
#   h1 10.0.0.1 ─ p1 ┐
#   h2 10.0.0.2 ─ p2 ┼ bridge-domain bd (pure L2)
#   h3 10.0.0.3 ─ p3 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e17
SOCK="$RUNDIR/$T.sock"

section "Topology (three bridged hosts, one L2 domain)"
i=1
for ns in h1 h2 h3; do
	nsadd $T-$ns
	vlink ${T}p$i $T-$ns eth0
	innns $T-$ns ip addr add 10.0.0.$i/24 dev eth0
	i=$((i+1))
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}p1 { driver afpacket; bridge-domain bd; }
    ${T}p2 { driver afpacket; bridge-domain bd; }
    ${T}p3 { driver afpacket; bridge-domain bd; }
}
bridge-domains { bd { } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "L2 reachability between all members"
expect_ping "h1 -> h2 bridged" $T-h1 10.0.0.2
expect_ping "h1 -> h3 bridged" $T-h1 10.0.0.3
expect_ping "h2 -> h3 bridged" $T-h2 10.0.0.3

section "MAC learning: the table has all three stations"
M1=$(innns $T-h1 cat /sys/class/net/eth0/address)
M2=$(innns $T-h2 cat /sys/class/net/eth0/address)
M3=$(innns $T-h3 cat /sys/class/net/eth0/address)
for m in "$M1" "$M2" "$M3"; do
	expect_show "MAC table learned $m" "$SOCK" "$(echo $m|tr a-z A-Z)|$m" -- show bridge-domains
done

section "Split-horizon: a known unicast is NOT flooded to uninvolved ports"
# warm learning for all three, then h2->h3 must not appear on h1's port
_ping $T-h2 "" 10.0.0.3 >/dev/null 2>&1
CAP="$RUNDIR/h1.pcap"; capture $T-h1 eth0 "icmp" "$CAP"
innns $T-h2 ping -c3 -i0.2 -W1 10.0.0.3 >/dev/null 2>&1
stop_capture
pcap_lacks "h1 does not see the h2->h3 unicast (no hairpin/flood)" "$CAP" "10\.0\.0\.2 > 10\.0\.0\.3"

section "Broadcast flooding reaches all other members"
C2="$RUNDIR/h2.pcap"; capture $T-h2 eth0 "arp" "$C2"; P2=$_CAP_PID
C3="$RUNDIR/h3.pcap"; capture $T-h3 eth0 "arp" "$C3"; P3=$_CAP_PID
innns $T-h1 python3 -c "from scapy.all import *
sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src=get_if_hwaddr('eth0'))/ARP(op=1,psrc='10.0.0.1',pdst='10.0.0.99'), iface='eth0', count=2, verbose=0)"
sleep 0.4; kill $P2 $P3 2>/dev/null; wait $P2 $P3 2>/dev/null
pcap_has "broadcast ARP from h1 floods to h2" "$C2" "who-has 10.0.0.99"
pcap_has "broadcast ARP from h1 floods to h3" "$C3" "who-has 10.0.0.99"

section "Unknown-unicast flooding (frame to an unlearned MAC)"
C2b="$RUNDIR/h2b.pcap"; capture $T-h2 eth0 "" "$C2b"; P2=$_CAP_PID
C3b="$RUNDIR/h3b.pcap"; capture $T-h3 eth0 "" "$C3b"; P3=$_CAP_PID
innns $T-h1 python3 -c "from scapy.all import *
sendp(Ether(dst='02:00:00:ab:cd:ef',src=get_if_hwaddr('eth0'))/IP(dst='10.0.0.9')/ICMP(), iface='eth0', count=3, verbose=0)"
sleep 0.4; kill $P2 $P3 2>/dev/null; wait $P2 $P3 2>/dev/null
pcap_has_l2 "unknown-unicast floods to h2" "$C2b" "02:00:00:ab:cd:ef"
pcap_has_l2 "unknown-unicast floods to h3" "$C3b" "02:00:00:ab:cd:ef"

section "Gratuitous ARP propagates to the domain"
C2g="$RUNDIR/h2g.pcap"; capture $T-h2 eth0 "arp" "$C2g"
innns $T-h1 python3 -c "from scapy.all import *
sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src=get_if_hwaddr('eth0'))/ARP(op=1,psrc='10.0.0.1',pdst='10.0.0.1'), iface='eth0', count=2, verbose=0)"
sleep 0.3; stop_capture
pcap_has "h2 sees h1's gratuitous ARP (who-has 10.0.0.1 tell 10.0.0.1)" "$C2g" "who-has 10.0.0.1 .*tell 10.0.0.1"

section "QinQ robustness: a double-tagged frame does not crash the switch"
innns $T-h1 python3 -c "from scapy.all import *
sendp(Ether(dst='ff:ff:ff:ff:ff:ff',src=get_if_hwaddr('eth0'))/Dot1Q(vlan=10)/Dot1Q(vlan=20)/IP(dst='10.0.0.2')/ICMP(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3
expect_ping "bridge still forwards after the QinQ frame" $T-h1 10.0.0.2
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panicked on a QinQ frame"; else pass "no panic on the double-tagged frame"; fi

finish
