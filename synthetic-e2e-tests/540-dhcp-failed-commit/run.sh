#!/usr/bin/env bash
# 540 - A commit that fails takes nothing from a lease, whatever it would
# have done to the interface.
#
#   LAN host 10.0.1.10 -- e540l 10.0.1.1/24 [Teraplane] e540w (dhcp) -- eth0 192.0.2.1/24 [peer]
#                                                                       dnsmasq, stopped once the lease is given
#
# The server is stopped as soon as the client is bound: a lease that is given
# up, or lost, cannot come back, and the checks below cannot pass by a second
# lease.
#
# What it holds Teraplane to:
#   - a port restart that fails (a port that does not exist) in a commit that
#     deletes the DHCP interface itself: the previous config is restored, and
#     the client is bound to the address it had, which answers, with the
#     default route;
#   - a live commit that fails (a GeoIP database that is not there) after it
#     replaced `dhcp` with the leased address as a static one: the same.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-120}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e540
SOCK="$RUNDIR/$T.sock"

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
vlink ${T}w $T-p eth0
peer_up $T-p eth0
dnsmasq_start $T-p eth0 || { finish; exit 1; }
cat >"$RUNDIR/teraplane.conf" <<EOF2
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}w { driver afpacket; dhcp; }
}
routing {
    table main {
    }
}
EOF2
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
C=${T}w

expect_eventually "$C is bound" 30 dhcp_is "$SOCK" $C bound
lease=$(dhcp_field "$SOCK" $C address); a=${lease%/*}
ip -n $T-p route replace 10.0.1.0/24 via "$a"
expect_ping "the peer reaches the leased address, $a" $T-p "$a"
expect_ping "the LAN host reaches $SRV by the default route" $T-h $SRV
DPID=$(cat "$RUNDIR/dnsmasq.pid")
kill -TERM "$DPID"
wait_for 5 bash -c "! kill -0 $DPID 2>/dev/null" && pass "the server is stopped: no lease can be had again" || fail "dnsmasq did not stop"

# held <what> : the lease is as it was, and used
held() {
	expect_eventually "$1: $C is bound" 5 dhcp_is "$SOCK" $C bound
	[ "$(dhcp_field "$SOCK" $C address)" = "$lease" ] && pass "$1: to the address it had, $lease" || fail "$1: its address is [$(dhcp_field "$SOCK" $C address)], want $lease"
	rc "$SOCK" show dhcp | grep -q "not used" && fail "$1: $(rc "$SOCK" show dhcp | grep "not used")" || pass "$1: the lease is used"
	expect_show "$1: show routes has 0.0.0.0/0 from dhcp" "$SOCK" "^0\.0\.0\.0/0 +$DHCP_GW +dhcp +$C" -- show routes
	expect_show "$1: and 192.0.2.0/24 on $C" "$SOCK" "^192\.0\.2\.0/24 .*$C" -- show routes
	ip -n $T-p neigh flush dev eth0
	expect_ping "$1: the leased address answers" $T-p "$a"
	expect_ping "$1: the LAN host reaches $SRV" $T-h $SRV
}

section "a port restart that fails, in a commit that deletes the DHCP interface"
rc "$SOCK" set interfaces missing540 driver afpacket >/dev/null
rc "$SOCK" delete interfaces $C >/dev/null
expect_fail "the commit fails: missing540 is not there" rc "$SOCK" commit
rc "$SOCK" discard >/dev/null
held "after the restore"

section "a live commit that fails, after it made the leased address a static one"
sed -e "/hostname/a geoip { country-database /nonexistent/teraplane-test.mmdb; }" -e "s|dhcp;|address $lease;|" "$RUNDIR/teraplane.conf" >"$RUNDIR/bad.conf"
expect_ok "config load: geoip with no database, $C address $lease in place of dhcp" rc "$SOCK" config load "$RUNDIR/bad.conf"
expect_fail "the commit fails: the database is not there" rc "$SOCK" commit
rc "$SOCK" discard >/dev/null
held "after the undo"
expect_show "show config still has dhcp on $C" "$SOCK" "dhcp" -- show config
finish
