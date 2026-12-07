#!/usr/bin/env bash
# 130 — a router is not a host: it stays silent where a host would answer. teraplane generates NO ICMP
# Port/Protocol Unreachable for traffic to a closed port on itself, NO Net/Host Unreachable for a
# no-route destination, and NO ICMP Redirect when it forwards a packet back out the interface it
# arrived on (a classic redirect trigger). It just drops (or forwards) silently. This completes the
# "router is not a host" contract that scenario 110 only half-pinned, and matters because those
# ICMP messages are both an information leak and an amplification lever.
#
#   hostA 10.0.0.10 ┐ subnet-A bridge ─ e130a teraplane e130b ─ hostB 10.9.0.10
#   gwhost 10.0.0.100 ┘ (owns 10.30.0.0/24)      route 10.30.0.0/24 -> 10.0.0.100 (same segment as hostA)
source "$(dirname "$0")/../lib/common.sh"
T=e130
SOCK="$RUNDIR/$T.sock"

section "Topology (hostA + a downstream gateway share subnet A -> redirect trigger)"
nsadd $T-a; nsadd $T-gw; nsadd $T-b
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
vlink ${T}pa $T-a eth0;  ip link set ${T}pa master ${T}br up
vlink ${T}pg $T-gw eth0; ip link set ${T}pg master ${T}br up
innns $T-a  ip addr add 10.0.0.10/24 dev eth0;  innns $T-a  ip route add default via 10.0.0.1
innns $T-gw ip addr add 10.0.0.100/24 dev eth0; innns $T-gw ip route add default via 10.0.0.1
innns $T-gw ip addr add 10.30.0.5/24 dev eth0   # gwhost owns the far subnet
vlink ${T}b $T-b eth0
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}bd {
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
        route 10.30.0.0/24 {
            next-hop 10.0.0.100;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-gw ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}bd/address)

section "a closed UDP port on the router draws NO ICMP Port Unreachable"
CAP="$RUNDIR/udp.pcap"; capture $T-a eth0 "icmp" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.0.1')/UDP(sport=1,dport=9999)/Raw(b'x'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no ICMP Port Unreachable came back from the router" "$CAP" "unreachable"

section "a TCP SYN to a closed router port draws NO RST and NO ICMP"
CAP2="$RUNDIR/tcp.pcap"; capture $T-a eth0 "tcp or icmp" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.0.1')/TCP(sport=4444,dport=9999,flags='S'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the router sent no TCP RST for the closed port" "$CAP2" "Flags \[R"
pcap_lacks "the router sent no ICMP for the closed TCP port" "$CAP2" "unreachable"

section "a no-route destination draws NO ICMP Net/Host Unreachable (silent drop)"
d0=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="no-route"{print $3+0}')
CAP3="$RUNDIR/nr.pcap"; capture $T-a eth0 "icmp" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='198.18.7.7')/ICMP(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "no ICMP Destination Unreachable came back for the no-route packet" "$CAP3" "unreachable"
d1=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="no-route"{print $3+0}')
[ "${d1:-0}" -gt "${d0:-0}" ] && pass "the no-route packet was dropped (counted), just not announced" || fail "no-route drop not counted"

section "forwarding back out the ingress interface draws NO ICMP Redirect"
CAP4="$RUNDIR/rd.pcap"; capture $T-a eth0 "icmp" "$CAP4"
innns $T-a ping -c2 -i0.3 -W2 10.30.0.5 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_lacks "the router sent hostA no ICMP Redirect for the same-interface hop" "$CAP4" "redirect"
expect_ping "hostA still reaches 10.30.0.5 via the downstream gateway (forwarded, not redirected)" $T-a 10.30.0.5

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
