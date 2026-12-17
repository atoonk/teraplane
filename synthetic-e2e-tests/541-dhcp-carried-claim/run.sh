#!/usr/bin/env bash
# 541 - Two clients are leased the same network, and a port restart makes the
# one that used it unusable: the other takes over.
#
#   LAN host 10.0.1.10 -- e541l 10.0.1.1/24 [Teraplane] e541w (dhcp) -- eth0 192.0.2.1/24 [peer]  dnsmasq .50 to .60
#                                           [Teraplane] e541a (dhcp) -- eth0 192.0.2.1/24 [other] dnsmasq .80 to .89
#
# Both servers lease 192.0.2.0/24. The first client to bind uses the network,
# the second holds its lease (538). Then one commit adds a port, which
# restarts them all, and makes the first client's leased address a static
# address of the LAN.
#
# What it holds Teraplane to:
#   - after that commit the first client's lease is held, and says why, and
#     the second client's lease is used: its network, its default route, and
#     the LAN host reaches the server behind it. The claim the first client
#     carried across the restart does not stand in the second one's way;
#   - with the static address gone again, by a live commit, one of the two is
#     used and the other held: never both, never neither.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-120}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e541
SOCK="$RUNDIR/$T.sock"

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
vlink ${T}w $T-p eth0
peer_up $T-p eth0
dnsmasq_start $T-p eth0 || { finish; exit 1; }
FIRSTLOG=$DNSMASQ_LOG
nsadd $T-b
vlink ${T}a $T-b eth0
peer_up $T-b eth0
mkdir "$RUNDIR/other"
DHCP_LOW=192.0.2.80 DHCP_HIGH=192.0.2.89 RUNDIR="$RUNDIR/other" dnsmasq_start $T-b eth0 || { finish; exit 1; }
DNSMASQ_LOG=$FIRSTLOG
nsadd $T-x
vlink ${T}x $T-x eth0
cat >"$RUNDIR/teraplane.conf" <<EOF2
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; }
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}w { driver afpacket; dhcp; }
}
routing {
    table main {
    }
}
EOF2
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
W=${T}w A=${T}a

unused() { rc "$SOCK" show dhcp | grep -q "^$1: the lease is not used: .*$2"; }
used() { dhcp_is "$SOCK" "$1" bound && ! rc "$SOCK" show dhcp | grep -q "^$1: the lease is not used"; }

section "the first client uses 192.0.2.0/24, the second holds its lease"
expect_eventually "$W is bound" 30 dhcp_is "$SOCK" $W bound
a=$(dhcp_field "$SOCK" $W address); a=${a%/*}
ip -n $T-p route replace 10.0.1.0/24 via "$a"
expect_ping "the LAN host reaches $SRV behind the first peer" $T-h $SRV
expect_ok "set interfaces $A dhcp; commit" set_commit "$SOCK" set interfaces $A dhcp
expect_eventually "$A is bound" 30 dhcp_is "$SOCK" $A bound
b=$(dhcp_field "$SOCK" $A address); b=${b%/*}
ip -n $T-b route replace 10.0.1.0/24 via "$b"
expect_eventually "$A's lease is held: the network is $W's" 5 unused $A "192.0.2.0/24 is the network of $W"
expect_ok "$W's lease is used" used $W

section "one commit: a port added (all ports restart), and $a/32 a static address of the LAN"
rc "$SOCK" set interfaces ${T}x driver afpacket >/dev/null
rc "$SOCK" set interfaces ${T}l address "$a/32" >/dev/null
expect_ok "commit" rc "$SOCK" commit
expect_eventually "$W's lease is held: $a is an address of ${T}l" 10 unused $W "$a is an address of ${T}l"
expect_eventually "$A's lease is used" 10 used $A
info "show dhcp: $(rc "$SOCK" show dhcp | grep "not used" | paste -sd';' -)"
expect_show "192.0.2.0/24 is connected on $A" "$SOCK" "^192\.0\.2\.0/24 .*connected +$A" -- show routes
expect_show "0.0.0.0/0 from dhcp is by $A" "$SOCK" "^0\.0\.0\.0/0 +$DHCP_GW +dhcp +$A" -- show routes
expect_ping "the LAN host reaches $SRV, behind the second peer now" $T-h $SRV
expect_ping "the second peer reaches $A's leased address, $b" $T-b "$b"

section "the static address deleted, live: one of the two is used"
expect_ok "delete interfaces ${T}l address $a/32; commit" set_commit "$SOCK" delete interfaces ${T}l address "$a/32"
sleep 1
n=0; used $W && n=$((n + 1)); used $A && n=$((n + 1))
[ "$n" = 1 ] && pass "one lease is used, the other held" || fail "$n leases are used, want 1: $(rc "$SOCK" show dhcp | paste -sd';' -)"
expect_ping "the LAN host reaches $SRV" $T-h $SRV
finish
