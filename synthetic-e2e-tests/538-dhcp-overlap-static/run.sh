#!/usr/bin/env bash
# 538 - A lease that collides with what the router has is held, not used; a
# lease turned into the same static address in one commit keeps working.
#
#   x host 10.0.1.10 -- e538x 10.0.1.1/24 [Teraplane] e538l 192.0.2.254/24 -- l host 192.0.2.11-.19
#                                         [Teraplane] e538w (dhcp) -- eth0 192.0.2.1/24 [peer, dnsmasq]
#
# The modem on the WAN hands out 192.0.2.50 to .60/24, the LAN's own range.
#
# What it holds Teraplane to:
#   - a lease for the LAN's network is bound and not used: `show dhcp` says
#     why, no address or network of it is installed, the LAN keeps
#     192.0.2.0/24, and the x host reaches LAN addresses never resolved before;
#     after `delete dhcp` the same;
#   - in another table (blue) the same lease is used; moved into the LAN's
#     table by commit it is held again, and the LAN keeps its network; moved
#     back it is used again;
#   - with the LAN moved off the range the lease is used: the peer pings it;
#   - a LAN given the leased address itself holds the lease again, and the
#     address stays the LAN's; when the LAN lets go of it the lease is used
#     again, network and all;
#   - `delete dhcp` + `set address <the leased address>/24` in ONE commit: the
#     peer pings that address with its neighbor cache flushed, and `show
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
for h in 11 12 13 14 15 16 17 18 19; do ip -n $T-l addr add 192.0.2.$h/24 dev eth0; done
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
    table blue {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# reach <what> <last octet> : the x host pings a LAN address Teraplane has not
# resolved before (a fresh one each time: a learned /32 would hide a lost
# network).
reach() { expect_eventually "$1" 10 ip netns exec $T-x ping -c1 -W1 192.0.2.$2; }
lan_net() { rc "$SOCK" show routes | grep -qE "^192\.0\.2\.0/24 .*${T}l"; }
wan_net() { rc "$SOCK" show routes | grep -qE "^192\.0\.2\.0/24 .*${T}w"; }
unused() { rc "$SOCK" show dhcp | grep -q "^${T}w: the lease is not used: .*$1"; }
used() { dhcp_is "$SOCK" ${T}w bound && ! rc "$SOCK" show dhcp | grep -q "^${T}w: the lease is not used"; }

section "before any lease"
reach "the x host reaches 192.0.2.11 on the LAN" 11

section "a lease for the LAN's own network is held, not used"
dnsmasq_start $T-p eth0 || { finish; exit 1; }
expect_eventually "${T}w is bound" 30 dhcp_is "$SOCK" ${T}w bound
addr=$(dhcp_field "$SOCK" ${T}w address); a=${addr%/*}; info "leased $addr"
expect_eventually "show dhcp says why it is not used" 5 unused "192.0.2.0/24 is the network of ${T}l"
info "$(rc "$SOCK" show dhcp | tail -1)"
lan_net && pass "show routes has 192.0.2.0/24 on ${T}l" || fail "192.0.2.0/24 is not on ${T}l: $(rc "$SOCK" show routes | grep '^192\.0\.2\.0/24')"
rc "$SOCK" show routes | grep -q "^$a/32 " && fail "the unused lease's $a/32 is installed" || pass "no $a/32: the address is not used"
rc "$SOCK" show rib | grep -qE "^192\.0\.2\.0/24 .*${T}w" && fail "the RIB has the lease's network on ${T}w" || pass "the RIB has nothing of the lease"
rc "$SOCK" show rib | grep -qE "^0\.0\.0\.0/0 +dhcp" && fail "the RIB has a default route from the unused lease" || pass "and no default route from it"
reach "the x host reaches 192.0.2.12, never resolved before" 12
grep -q "lease collides with what this router has" "$LASTLOG" && pass "the collision is logged" || fail "no warning about the collision in the log"

section "the lease goes: the LAN still has its network"
expect_ok "delete interfaces ${T}w dhcp; commit" set_commit "$SOCK" delete interfaces ${T}w dhcp
expect_show "show dhcp has no client" "$SOCK" "no dhcp clients configured" -- show dhcp
lan_net && pass "show routes has 192.0.2.0/24 on ${T}l" || fail "192.0.2.0/24 is not on ${T}l: $(rc "$SOCK" show routes | grep '^192\.0\.2\.0/24')"
reach "the x host reaches 192.0.2.13, never resolved before" 13

section "the same lease in another table is used; moved into the LAN's table it is held"
rc "$SOCK" set interfaces ${T}w table blue >/dev/null
rc "$SOCK" set interfaces ${T}w dhcp >/dev/null
expect_ok "${T}w in table blue, with dhcp: commit" rc "$SOCK" commit
expect_eventually "${T}w is bound, and the lease used" 30 used
expect_show "blue has 192.0.2.0/24 on ${T}w" "$SOCK" "^192\.0\.2\.0/24 .*${T}w" -- show routes -table blue
lan_net && pass "main still has 192.0.2.0/24 on ${T}l" || fail "main lost 192.0.2.0/24"
reach "the x host reaches 192.0.2.14" 14
expect_ok "${T}w moved to main: commit" set_commit "$SOCK" delete interfaces ${T}w table
expect_eventually "the lease is held again" 10 unused "192.0.2.0/24 is the network of ${T}l"
lan_net && pass "main has 192.0.2.0/24 on ${T}l" || fail "192.0.2.0/24 is not on ${T}l: $(rc "$SOCK" show routes | grep '^192\.0\.2\.0/24')"
reach "the x host reaches 192.0.2.15, never resolved before" 15
expect_ok "${T}w back to blue: commit" set_commit "$SOCK" set interfaces ${T}w table blue
expect_eventually "the lease is used again" 10 used
reach "the x host reaches 192.0.2.16, never resolved before" 16
expect_ok "${T}w to main again: commit" set_commit "$SOCK" delete interfaces ${T}w table

section "the LAN moves off the range: the lease is used"
rc "$SOCK" set interfaces ${T}l address 10.0.2.1/24 >/dev/null
rc "$SOCK" delete interfaces ${T}l address 192.0.2.254/24 >/dev/null
expect_ok "the LAN moved: commit" rc "$SOCK" commit
expect_eventually "the lease is used" 10 used
addr=$(dhcp_field "$SOCK" ${T}w address); a=${addr%/*}
expect_eventually "show routes has 192.0.2.0/24 on ${T}w" 5 wan_net
ip -n $T-p neigh flush dev eth0
expect_eventually "the peer pings $a" 10 ip netns exec $T-p ping -c1 -W1 "$a"

section "the LAN takes the leased address itself, then lets it go"
expect_ok "set interfaces ${T}l address $addr; commit" set_commit "$SOCK" set interfaces ${T}l address "$addr"
expect_eventually "the lease is held: the address is the LAN's" 10 unused "$a is an address of ${T}l"
info "$a in show routes: $(rc "$SOCK" show routes | grep -E "^$a/32 " | tr -s ' ')"
rc "$SOCK" show routes | grep -qE "^$a/32 .*${T}l" && pass "$a/32 is the LAN's" || fail "$a/32 is not on ${T}l"
expect_eventually "the x host pings $a, the router's own LAN address" 10 ip netns exec $T-x ping -c1 -W1 "$a"
expect_ok "delete interfaces ${T}l address $addr; commit" set_commit "$SOCK" delete interfaces ${T}l address "$addr"
expect_eventually "the lease is used again" 10 used
expect_eventually "show routes has 192.0.2.0/24 on ${T}w" 5 wan_net
rc "$SOCK" show routes | grep -qE "^$a/32 .*${T}w" && pass "$a/32 is ${T}w's" || fail "$a/32 is not on ${T}w: $(rc "$SOCK" show routes | grep -E "^$a/32 ")"
ip -n $T-p neigh flush dev eth0
expect_eventually "the peer pings $a" 10 ip netns exec $T-p ping -c1 -W1 "$a"
expect_eventually "and reaches a fresh address behind the router: 10.0.1.10" 10 bash -c "ip -n $T-p route replace 10.0.1.0/24 via $a && ip netns exec $T-p ping -c1 -W1 10.0.1.10 >/dev/null"

section "a lease turned into the same static address, in one commit"
expect_ok "delete dhcp" rc "$SOCK" delete interfaces ${T}w dhcp
expect_ok "set address $addr" rc "$SOCK" set interfaces ${T}w address "$addr"
expect_ok "one commit" rc "$SOCK" commit
ip -n $T-p neigh flush dev eth0
expect_eventually "the peer pings $a with its neighbor cache flushed" 10 ip netns exec $T-p ping -c1 -W1 "$a"
expect_show "show routes has $a/32" "$SOCK" "^$a/32 " -- show routes
expect_show "and 192.0.2.0/24 on ${T}w" "$SOCK" "^192\.0\.2\.0/24 .*${T}w" -- show routes
finish
