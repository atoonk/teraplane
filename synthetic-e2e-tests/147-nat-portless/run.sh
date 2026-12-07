#!/usr/bin/env bash
# 147 — masquerade of a PORTLESS protocol. PAT normally demuxes return traffic by L4 port, but GRE
# and ESP have no ports, so teraplane keys their sessions on addresses alone (protocol + src/dst, ports
# 0). This test pushes a GRE flow (proto 47) from an inside host through the masquerade: the outbound
# GRE leaves with the external source, a portless session is created, and a GRE packet coming back to
# the external address is un-NAT'd by that address-only session and delivered to the right inside
# host. Scenarios 18/83 covered TCP/UDP/ICMP PAT; this pins the portless path.
#
#   inside 10.0.0.10 ─ e147i (nat inside) teraplane e147w (nat outside, 203.0.113.1) ─ wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e147
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0; vlink ${T}w $T-wan eth0
innns $T-in ip addr add 10.0.0.10/24 dev eth0; innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i {
        driver afpacket;
        address 10.0.0.1/24;
        nat inside;
    }
    ${T}w {
        driver afpacket;
        address 203.0.113.1/30;
        nat outside;
    }
}
nat {
    masquerade lan {
        from 10.0.0.0/24;
        to 203.0.113.1;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-wan ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}i/address); WGMAC=$(cat /sys/class/net/${T}w/address)

section "an outbound GRE flow is masqueraded to the external source (portless session)"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "proto 47" "$CAP"
innns $T-in python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/GRE()/IP(src='192.168.9.1',dst='192.168.9.2')/ICMP(), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
pcap_has  "the WAN sees the GRE flow sourced from 203.0.113.1 (masqueraded)" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2: GREv0"
pcap_lacks "the private inside source never leaked to the WAN"               "$CAP" "10\.0\.0\.10 >"
expect_show "a portless masquerade session was created for GRE" "$SOCK" "gre|47|203.0.113" -- show nat sessions

section "a GRE packet coming back to the external address is un-NAT'd to the inside host"
CAPI="$RUNDIR/in.pcap"; capture $T-in eth0 "proto 47" "$CAPI"
innns $T-wan python3 -c "from scapy.all import *; sendp(Ether(dst='$WGMAC')/IP(src='203.0.113.2',dst='203.0.113.1')/GRE()/IP(src='192.168.9.2',dst='192.168.9.1')/ICMP(type=0), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
pcap_has "the return GRE was restored to the inside host 10.0.0.10 (address-only un-NAT)" "$CAPI" "203\.0\.113\.2 > 10\.0\.0\.10: GREv0"

section "sanity"
expect_ping "ordinary masqueraded traffic also still works" $T-in 203.0.113.2
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
