#!/usr/bin/env bash
# 536 - An LACP bond takes its address, and the default route, from a DHCP
# server.
#
#                                          e536m0 ==== m0 ┐
#   LAN host 10.0.1.10 -- e536l [Teraplane] bond0 (dhcp)  ├ pbond (802.3ad) 192.0.2.1/24 [peer]
#                        10.0.1.1/24       e536m1 ==== m1 ┘ dnsmasq, 192.0.2.50 to .60, 2 min
#                                                           server 198.51.100.10 (a dummy)
#
# 534 on a bond: the peer is the Linux bonding driver in 802.3ad mode over two
# veths, with dnsmasq on the bond.
#
# What it holds Teraplane to:
#   - `dhcp;` on bond0 gets a lease once the bundle has formed: `show dhcp`
#     says bound, with an address of the server's range and mask, its router
#     and server, for 120 s, and the client is the bond's, sending from the
#     bond's MAC;
#   - the router becomes 0.0.0.0/0 from source dhcp at distance 254 via bond0,
#     the leased network is connected there: the peer pings the leased
#     address, and the LAN host reaches the server through the route;
#   - the lease is renewed at T1, a minute in, for the same address;
#   - `no-default-route`, set by commit, takes the route and keeps the address;
#   - `delete interfaces bond0 dhcp` and a commit send a DHCPRELEASE, and the
#     address, its network and the client are gone.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e536
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
mlink ${T}m0 $T-p m0
mlink ${T}m1 $T-p m1
kbond $T-p pbond - "lacp_rate fast" m0 m1
peer_up $T-p pbond
dnsmasq_start $T-p pbond || { finish; exit 1; }
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0 {
        bond { member ${T}m0; member ${T}m1; lacp active; }
        dhcp;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
bundled() { kbond_bundled $T-p pbond m0 && kbond_bundled $T-p pbond m1; }
expect_eventually "the bundle forms, both members" 15 bundled
wait_for 30 dhcp_is "$SOCK" bond0 bound
BMAC=$(lacp_field "$SOCK" bond0 - mac)
grep -q "DHCPACK(pbond) .* $BMAC " "$DNSMASQ_LOG" && pass "the lease is for the bond's MAC, $BMAC" || fail "no DHCPACK for the bond's MAC [$BMAC]: $(grep DHCPACK "$DNSMASQ_LOG" | head -2)"

DHCP_CAPDEV=pbond
dhcp_lab "$SOCK" bond0 $T-p interfaces bond0 dhcp
finish
