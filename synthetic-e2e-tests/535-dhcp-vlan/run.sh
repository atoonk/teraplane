#!/usr/bin/env bash
# 535 - A VLAN takes its address, and the default route, from a DHCP server.
#
#   LAN host 10.0.1.10 -- e535l 10.0.1.1/24 [Teraplane] e535w.100 (dhcp) -- eth0.100 192.0.2.1/24 [peer]
#                                                                           dnsmasq, 192.0.2.50 to .60, 2 min
#                                                                           server 198.51.100.10 (a dummy)
#
# 534 on VLAN 100 of the port: the peer's dnsmasq serves its eth0.100 only,
# so a request that leaves untagged, or on another VLAN, is never answered.
#
# What it holds Teraplane to:
#   - `vlan 100 { dhcp; }` gets a lease for e535w.100: `show dhcp` says bound,
#     with an address of the server's range and mask, its router and server,
#     for 120 s; the DHCP exchange goes out and comes back tagged;
#   - the router becomes 0.0.0.0/0 from source dhcp at distance 254 via
#     e535w.100, the leased network is connected there: the peer pings the
#     leased address, and the LAN host reaches the server through the route;
#   - the lease is renewed at T1, a minute in, for the same address;
#   - `no-default-route`, set by commit, takes the route and keeps the address;
#   - `delete interfaces e535w vlan 100 dhcp` and a commit send a DHCPRELEASE,
#     and the address, its network and the client are gone.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e535
SOCK="$RUNDIR/$T.sock"

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
vlink ${T}w $T-p eth0
ip -n $T-p link add link eth0 name eth0.100 type vlan id 100
ip -n $T-p link set eth0.100 up
peer_up $T-p eth0.100
dnsmasq_start $T-p eth0.100 || { finish; exit 1; }
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}w {
        driver afpacket;
        vlan 100 { dhcp; }
    }
}
routing {
    table main {
    }
}
EOF
capture $T-p eth0 "udp port 67 or udp port 68" "$RUNDIR/wire.pcap"; CAP=$_CAP_PID
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
wait_for 30 dhcp_is "$SOCK" ${T}w.100 bound
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
section "the exchange on the wire"
n=$(tcpdump -e -n -r "$RUNDIR/wire.pcap" 2>/dev/null | wc -l)
t=$(tcpdump -e -n -r "$RUNDIR/wire.pcap" 2>/dev/null | grep -c "vlan 100,")
[ "$n" -ge 4 ] && [ "$t" = "$n" ] && pass "all $n DHCP frames on the port are tagged for VLAN 100" || fail "$t of $n DHCP frames tagged for VLAN 100"

DHCP_CAPDEV=eth0.100
dhcp_lab "$SOCK" ${T}w.100 $T-p interfaces ${T}w vlan 100 dhcp
finish
