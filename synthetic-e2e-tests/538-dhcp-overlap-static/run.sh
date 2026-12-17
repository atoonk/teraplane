#!/usr/bin/env bash
# 538 - A lease must not take a network from another interface, and a lease
# turned into the same static address in one commit keeps working.
#
#   x host 10.0.1.10 -- e538x 10.0.1.1/24 [Teraplane] e538l 192.0.2.254/24 -- l host 192.0.2.11-.13
#                                         [Teraplane] e538w (dhcp) -- eth0 192.0.2.1/24 [peer, dnsmasq]
#
# The modem on the WAN hands out 192.0.2.50 to .60/24, the LAN's own range.
#
# What it holds Teraplane to:
#   - with the lease bound, the LAN keeps 192.0.2.0/24: the x host reaches a
#     LAN address never resolved before, and `show routes` has the network on
#     e538l; the leased address itself is the router's;
#   - after `delete interfaces e538w dhcp`, the same, for another fresh LAN
#     address: the network was never lost;
#   - with the LAN moved off the range, a lease again; then in ONE commit
#     `delete ... dhcp` and `set ... address <the leased address>/24`: the
#     peer pings that address after its neighbor cache is flushed, and `show
#     routes` has the address and its network.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e538
SOCK="$RUNDIR/$T.sock"

section "Topology"
lan_up $T-x ${T}x
nsadd $T-l
vlink ${T}l $T-l eth0
for h in 11 12 13; do ip -n $T-l addr add 192.0.2.$h/24 dev eth0; done
ip -n $T-l route add default via 192.0.2.254
nsadd $T-p
vlink ${T}w $T-p eth0
peer_up $T-p eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}x { driver afpacket; address 10.0.1.1/24; }
    ${T}l { driver afpacket; address 192.0.2.254/24; }
    ${T}w { driver afpacket; dhcp; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# reach <what> <last octet> : the x host pings a LAN address Teraplane has not
# resolved before (a fresh one each time: a learned /32 would hide a lost
# network).
reach() { expect_eventually "$1" 10 ip netns exec $T-x ping -c1 -W1 192.0.2.$2; }
lan_net() { rc "$SOCK" show routes | grep -qE "^192\.0\.2\.0/24 .*${T}l"; }

section "before any lease"
reach "the x host reaches 192.0.2.11 on the LAN" 11

section "a lease for the LAN's own network"
dnsmasq_start $T-p eth0 || { finish; exit 1; }
expect_eventually "${T}w is bound" 30 dhcp_is "$SOCK" ${T}w bound
addr=$(dhcp_field "$SOCK" ${T}w address); info "leased $addr"
lan_net && pass "show routes has 192.0.2.0/24 on ${T}l" || fail "192.0.2.0/24 is not on ${T}l: $(rc "$SOCK" show routes | grep '^192\.0\.2\.0/24')"
reach "the x host reaches 192.0.2.12, never resolved before" 12
grep -q "already connected on another interface" "$LASTLOG" && pass "the clash is logged: $(grep -m1 -o 'leased network is already[^"]*' "$LASTLOG")" || fail "no warning about the clash in the log"

section "the lease goes: the LAN still has its network"
expect_ok "delete interfaces ${T}w dhcp; commit" set_commit "$SOCK" delete interfaces ${T}w dhcp
expect_show "show dhcp has no client" "$SOCK" "no dhcp clients configured" -- show dhcp
lan_net && pass "show routes has 192.0.2.0/24 on ${T}l" || fail "192.0.2.0/24 is not on ${T}l: $(rc "$SOCK" show routes | grep '^192\.0\.2\.0/24')"
reach "the x host reaches 192.0.2.13, never resolved before" 13

section "a lease turned into the same static address, in one commit"
rc "$SOCK" set interfaces ${T}l address 10.0.2.1/24 >/dev/null
rc "$SOCK" delete interfaces ${T}l address 192.0.2.254/24 >/dev/null
expect_ok "the LAN moved off the range: commit" rc "$SOCK" commit
expect_ok "set interfaces ${T}w dhcp; commit" set_commit "$SOCK" set interfaces ${T}w dhcp
expect_eventually "${T}w is bound" 30 dhcp_is "$SOCK" ${T}w bound
addr=$(dhcp_field "$SOCK" ${T}w address); a=${addr%/*}
expect_ok "delete dhcp" rc "$SOCK" delete interfaces ${T}w dhcp
expect_ok "set address $addr" rc "$SOCK" set interfaces ${T}w address "$addr"
expect_ok "one commit" rc "$SOCK" commit
ip -n $T-p neigh flush dev eth0
expect_eventually "the peer pings $a with its neighbor cache flushed" 10 ip netns exec $T-p ping -c1 -W1 "$a"
expect_show "show routes has $a/32" "$SOCK" "^$a/32 " -- show routes
expect_show "and 192.0.2.0/24 on ${T}w" "$SOCK" "^192\.0\.2\.0/24 .*${T}w" -- show routes
finish
