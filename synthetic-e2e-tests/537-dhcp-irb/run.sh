#!/usr/bin/env bash
# 537 - An IRB unit takes its address, and the default route, from a DHCP server.
#
#   host 192.0.2.100 -- e537b [Teraplane bd1, irb.10 (dhcp)] e537a -- eth0 192.0.2.1/24 [peer]
#                                                                      dnsmasq, 192.0.2.50 to .60, 2 min
#                                                                      server 198.51.100.10 (a dummy)
#
# The bridge domain's only L3 face is irb.10, with no address of its own: the
# client sends untagged frames from the domain's MAC into the domain, and the
# bridge hands the replies to the unit. A plain host sits on the other port.
#
# What it holds Teraplane to:
#   - `dhcp;` on irb unit 10 gets a lease, shown as irb.10: bound, with an
#     address of the server's range, its router and server, for 120 s;
#   - the router becomes 0.0.0.0/0 in the RIB, source dhcp, distance 254, via
#     irb.10; the leased network is connected on irb.10;
#   - the peer pings the leased address, and so does the host behind the other
#     port: the bridge still carries the domain's frames;
#   - the lease is renewed at T1, a minute in, for the same address;
#   - `no-default-route`, by commit, takes the route away and keeps the address;
#   - `delete interfaces irb unit 10 dhcp` and a commit send a DHCPRELEASE, and
#     the address, its network and the client are gone.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e537
SOCK="$RUNDIR/$T.sock"
C=irb.10

section "Topology"
nsadd $T-h
vlink ${T}b $T-h eth0
ip -n $T-h addr add 192.0.2.100/24 dev eth0
nsadd $T-p
vlink ${T}a $T-p eth0
peer_up $T-p eth0
dnsmasq_start $T-p eth0 || { finish; exit 1; }
cat >"$RUNDIR/teraplane.conf" <<EOT
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; bridge-domain bd1; }
    ${T}b { driver afpacket; bridge-domain bd1; }
    irb { unit 10 { dhcp; } }
}
bridge-domains {
    bd1 { l3-interface irb.10; }
}
routing {
    table main {
    }
}
EOT
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

dhcp_lease "$SOCK" $C
section "traffic through the leased address"
expect_ping "the peer reaches the leased address" $T-p "$DHCP_A"
expect_ping "the host behind ${T}b reaches the leased address" $T-h "$DHCP_A"
expect_ping "the host behind ${T}b reaches the peer through the bridge" $T-h $DHCP_GW
dhcp_renewal "$SOCK" $C
dhcp_noroute "$SOCK" $C interfaces irb unit 10 dhcp
expect_ping "the host behind ${T}b still reaches the leased address" $T-h "$DHCP_A"
dhcp_release "$SOCK" $T-p interfaces irb unit 10 dhcp
finish
