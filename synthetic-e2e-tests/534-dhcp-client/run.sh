#!/usr/bin/env bash
# 534 - A port takes its address, and the default route, from a DHCP server.
#
#   LAN host 10.0.1.10 -- e534l 10.0.1.1/24 [Teraplane] e534w (dhcp) -- eth0 192.0.2.1/24 [peer]
#                                                                       dnsmasq, 192.0.2.50 to .60, 2 min
#                                                                       server 198.51.100.10 (a dummy)
#
# The peer is a namespace running dnsmasq; the server's address is on a dummy
# behind it, so only the default route the lease brings reaches it.
#
# What it holds Teraplane to:
#   - `dhcp;` on a port gets a lease: `show dhcp` says bound, with an address
#     of the server's range and mask, the server's router and the server
#     itself, for 120 s;
#   - the router becomes 0.0.0.0/0 in the RIB, from source dhcp at distance
#     254, and the leased network is connected: the peer pings the leased
#     address, and a host on the LAN reaches the server through the route;
#   - the lease is renewed at T1, a minute in, with a request for the same
#     address, and runs from there;
#   - `no-default-route`, set by commit, takes the route away and keeps the
#     address;
#   - `delete interfaces e534w dhcp` and a commit send a DHCPRELEASE for the
#     address, and the address, its network and the client are gone;
#   - a commit that restarts the ports (a port added) keeps the lease: no
#     DHCPRELEASE, no DISCOVER, the same address on the new workers (it
#     answers a ping), and the default route back;
#   - a port restart that fails (a port that does not exist), with the dhcp
#     hostname changed, or dhcp deleted, in the same commit: the previous
#     config is restored, and with it the lease, untouched: no RELEASE, no
#     DISCOVER;
#   - a live commit that fails (a GeoIP database that is not there) after it
#     put an address in the leased network on the LAN, or the leased address
#     itself: after the undo the leased address answers and show routes has
#     its network and address on the WAN;
#   - stopped with SIGTERM, the daemon gives its lease back: a DHCPRELEASE.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e534
SOCK="$RUNDIR/$T.sock"

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p
vlink ${T}w $T-p eth0
peer_up $T-p eth0
dnsmasq_start $T-p eth0 || { finish; exit 1; }
cat >"$RUNDIR/teraplane.conf" <<EOF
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
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

DHCP_CAPDEV=eth0
dhcp_lab "$SOCK" ${T}w $T-p interfaces ${T}w dhcp

releases() { grep -c "DHCPRELEASE(" "$DNSMASQ_LOG"; }
more_releases() { [ "$(releases)" -gt "$1" ]; }
bound_with_default() { dhcp_is "$SOCK" ${T}w bound && rc "$SOCK" show rib | grep -qE "^0\.0\.0\.0/0 +dhcp +254 .*$DHCP_GW +${T}w"; }

discovers() { grep -c "DHCPDISCOVER(" "$DNSMASQ_LOG"; }

section "a commit that restarts the ports: the lease is kept"
expect_ok "set interfaces ${T}w dhcp; commit" set_commit "$SOCK" set interfaces ${T}w dhcp
expect_eventually "${T}w is bound, with the default route" 30 bound_with_default
nsadd $T-x
vlink ${T}x $T-x eth0
rc "$SOCK" set interfaces ${T}x driver afpacket >/dev/null 2>&1
PLAN=$(rc "$SOCK" show diff 2>&1)
grep -q "port restart" <<<"$PLAN" && pass "the plan says so: $(grep -m1 'port restart' <<<"$PLAN" | sed 's/  */ /g')" \
	|| { fail "the plan names no port restart"; sed 's/^/    /' <<<"$PLAN"; }
a=$(dhcp_field "$SOCK" ${T}w address)
n=$(releases) k=$(discovers)
expect_ok "commit" rc "$SOCK" commit
expect_eventually "${T}w is bound, and 0.0.0.0/0 from dhcp is there" 30 bound_with_default
b=$(dhcp_field "$SOCK" ${T}w address)
[ "$b" = "$a" ] && pass "the address is the one it had: $a" || fail "the address was $a, now $b"
expect_eventually "the new workers answer on ${a%/*}" 15 ip netns exec $T-p ping -c1 -W1 "${a%/*}"
sleep 2
[ "$(releases)" = "$n" ] && pass "no DHCPRELEASE" || fail "dnsmasq logged $(( $(releases) - n )) DHCPRELEASE"
[ "$(discovers)" = "$k" ] && pass "no DHCPDISCOVER" || fail "dnsmasq logged $(( $(discovers) - k )) DHCPDISCOVER"
info "dnsmasq: $(grep -E 'DHCP(RELEASE|DISCOVER|ACK)\(' "$DNSMASQ_LOG" | tail -3 | sed 's/.*\(DHCP[A-Z]*\)(\([^)]*\)) \([0-9.]*\).*/\1 \3/' | paste -sd, -)"

section "a port restart that fails, with a dhcp option changed in it: the old configuration comes back with its lease"
a=$(dhcp_field "$SOCK" ${T}w address)
n=$(releases) k=$(discovers)
rc "$SOCK" set interfaces ${T}w dhcp hostname other >/dev/null
rc "$SOCK" set interfaces ${T}nope driver afpacket >/dev/null
OUT=$(rc "$SOCK" commit 2>&1)
grep -q "previous config restored" <<<"$OUT" && pass "the commit failed and the previous config was restored" || fail "commit: $OUT"
rc "$SOCK" discard >/dev/null 2>&1
expect_eventually "${T}w is bound, with the default route" 30 bound_with_default
b=$(dhcp_field "$SOCK" ${T}w address)
[ "$b" = "$a" ] && pass "the address is the one it had: $a" || fail "the address was $a, now $b"
expect_eventually "the restored workers answer on ${a%/*}" 15 ip netns exec $T-p ping -c1 -W1 "${a%/*}"
sleep 2
[ "$(releases)" = "$n" ] && pass "no DHCPRELEASE" || fail "dnsmasq logged $(( $(releases) - n )) DHCPRELEASE"
[ "$(discovers)" = "$k" ] && pass "no DHCPDISCOVER" || fail "dnsmasq logged $(( $(discovers) - k )) DHCPDISCOVER"

section "a dhcp option changed by a live commit: the old lease is given back first, the new one stays"
n=$(releases) k=$(discovers)
expect_ok "set interfaces ${T}w dhcp hostname other; commit" set_commit "$SOCK" set interfaces ${T}w dhcp hostname other
expect_eventually "${T}w is bound, with the default route" 30 bound_with_default
sleep 3
[ "$(releases)" = "$((n + 1))" ] && pass "one DHCPRELEASE" || fail "dnsmasq logged $(( $(releases) - n )) DHCPRELEASE, want 1"
ORDER=$(grep -E 'DHCP(RELEASE|DISCOVER|ACK)\(' "$DNSMASQ_LOG" | sed 's/.*\(DHCP[A-Z]*\)(.*/\1/' | tail -4 | paste -sd, -)
case "$ORDER" in
*DHCPRELEASE,DHCPDISCOVER,DHCPACK) pass "the release came before the new client asked: $ORDER" ;;
*DHCPRELEASE,DHCPACK) pass "the release came before the new lease: $ORDER" ;;
*) fail "the server saw $ORDER; want the DHCPRELEASE, then the DHCPDISCOVER, then the DHCPACK" ;;
esac
b=$(dhcp_field "$SOCK" ${T}w address)
grep -q " ${b%/*} " "$RUNDIR/dnsmasq.leases" && pass "the server still has the lease of ${b%/*}" || fail "the server has no lease of ${b%/*}: $(cat "$RUNDIR/dnsmasq.leases")"
expect_ok "delete interfaces ${T}w dhcp hostname; commit" set_commit "$SOCK" delete interfaces ${T}w dhcp hostname
expect_eventually "${T}w is bound, with the default route" 30 bound_with_default

section "a port restart that fails, with dhcp deleted in it: the lease stays"
a=$(dhcp_field "$SOCK" ${T}w address)
n=$(releases) k=$(discovers)
rc "$SOCK" delete interfaces ${T}w dhcp >/dev/null
rc "$SOCK" set interfaces ${T}nope driver afpacket >/dev/null
OUT=$(rc "$SOCK" commit 2>&1)
grep -q "previous config restored" <<<"$OUT" && pass "the commit failed and the previous config was restored" || fail "commit: $OUT"
rc "$SOCK" discard >/dev/null 2>&1
same_lease() { bound_with_default && [ "$(dhcp_field "$SOCK" ${T}w address)" = "$a" ]; }
expect_eventually "${T}w is bound to $a, with the default route" 30 same_lease
expect_eventually "the restored workers answer on ${a%/*}" 15 ip netns exec $T-p ping -c1 -W1 "${a%/*}"
sleep 2
[ "$(releases)" = "$n" ] && pass "no DHCPRELEASE" || fail "dnsmasq logged $(( $(releases) - n )) DHCPRELEASE"
[ "$(discovers)" = "$k" ] && pass "no DHCPDISCOVER" || fail "dnsmasq logged $(( $(discovers) - k )) DHCPDISCOVER"

section "a commit that fails after an address step in the leased network: the lease is whole again"
for step in "192.0.2.253/24" "$a"; do
	# The running configuration, with the address on the LAN and a GeoIP
	# database that is not there: the GeoIP step fails after the address step.
	rc "$SOCK" show config | sed -e "/hostname $T;/a geoip { country-database /nonexistent/e534.mmdb; }" \
		-e "/${T}l {/,/}/s|address 10.0.1.1/24;|address 10.0.1.1/24; address $step;|" >"$RUNDIR/bad.conf"
	grep -q "address $step" "$RUNDIR/bad.conf" && grep -q nonexistent "$RUNDIR/bad.conf" || fail "the bad config was not built: $(cat "$RUNDIR/bad.conf")"
	rc "$SOCK" config load "$RUNDIR/bad.conf" >/dev/null || fail "config load: rejected"
	OUT=$(rc "$SOCK" commit 2>&1) && fail "the commit with $step and a missing GeoIP database succeeded" || pass "the commit with $step on the LAN failed: $(head -1 <<<"$OUT" | cut -c1-90)"
	rc "$SOCK" discard >/dev/null 2>&1
	ip -n $T-p neigh flush dev eth0
	expect_eventually "the peer pings ${a%/*} with its neighbor cache flushed" 10 ip netns exec $T-p ping -c1 -W1 "${a%/*}"
	expect_show "show routes has 192.0.2.0/24 on ${T}w" "$SOCK" "^192\.0\.2\.0/24 .*${T}w" -- show routes
	expect_show "and ${a%/*}/32 on ${T}w" "$SOCK" "^${a%/*}/32 .*${T}w" -- show routes
done

section "stopped with SIGTERM: the lease is given back"
a=$(dhcp_field "$SOCK" ${T}w address); a=${a%/*}
n=$(releases)
PID=$LASTPID
kill -TERM "$PID" 2>/dev/null
wait_for 10 bash -c "! kill -0 $PID 2>/dev/null" && pass "teraplane exited" || fail "teraplane did not exit"
expect_eventually "dnsmasq logged a DHCPRELEASE of $a" 5 more_releases "$n"
grep "DHCPRELEASE(" "$DNSMASQ_LOG" | tail -1 | grep -q " $a " && pass "the release is for $a" || fail "the last release was: $(grep "DHCPRELEASE(" "$DNSMASQ_LOG" | tail -1)"
finish
