#!/usr/bin/env bash
# 91 — ARP behaviours. teraplane answers an ARP request for its own address, LEARNS the
# requester from that request, updates the neighbor when a host's MAC changes (a
# gratuitous ARP / move), and does NOT answer for addresses it doesn't own. These are the
# resolution mechanics behind every routed v4 path.
#
#   hostA 10.0.0.10 ─ e91a teraplane e91b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e91
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "teraplane answers an ARP request for its own address, and learns the requester"
CAP="$RUNDIR/arp.pcap"; capture $T-a eth0 "arp" "$CAP"
innns $T-a python3 -c "from scapy.all import Ether,ARP,srp; srp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(op=1,pdst='10.0.0.1',psrc='10.0.0.10'), iface='eth0', timeout=1, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_has "teraplane replied to the ARP for 10.0.0.1" "$CAP" "is-at|Reply 10.0.0.1"
expect_show "teraplane learned the requester 10.0.0.10 from its ARP" "$SOCK" "10.0.0.10" -- show neighbors

section "teraplane does NOT answer ARP for an address it does not own"
CAP2="$RUNDIR/arp2.pcap"; capture $T-a eth0 "arp" "$CAP2"
innns $T-a python3 -c "from scapy.all import Ether,ARP,srp; srp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(op=1,pdst='10.0.0.250',psrc='10.0.0.10'), iface='eth0', timeout=1, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_lacks "no ARP reply for the unowned 10.0.0.250" "$CAP2" "is-at.*10.0.0.250|Reply 10.0.0.250"

section "a gratuitous ARP updates the neighbor's MAC (host move / NIC swap)"
NEWMAC="02:aa:bb:cc:dd:ee"
innns $T-a python3 -c "from scapy.all import Ether,ARP,sendp; sendp(Ether(src='$NEWMAC',dst='ff:ff:ff:ff:ff:ff')/ARP(op=2,hwsrc='$NEWMAC',psrc='10.0.0.10',pdst='10.0.0.10'), iface='eth0', count=2, verbose=0)" 2>/dev/null
sleep 0.4
expect_show "show neighbors now maps 10.0.0.10 to the new MAC" "$SOCK" "$NEWMAC|02:AA:BB:CC:DD:EE" -- show neighbors

section "normal routed forwarding still resolves via ARP end-to-end"
# (restore hostA's real MAC by having it speak normally, then forward across)
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_ping "hostA -> hostB across the router (ARP-resolved both sides)" $T-a 10.0.1.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
