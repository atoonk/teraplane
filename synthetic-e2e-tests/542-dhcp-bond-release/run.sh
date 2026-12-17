#!/usr/bin/env bash
# 542 - dhcp is deleted from a bond in a commit that restarts the ports: the
# DHCPRELEASE waits for the bundle, and reaches the server.
#
#                                          e542m0 ==== m0 ┐
#   LAN host 10.0.1.10 -- e542l [Teraplane] bond0 (dhcp)  ├ pbond (802.3ad) 192.0.2.1/24 [peer]
#                        10.0.1.1/24       e542m1 ==== m1 ┘ dnsmasq, 192.0.2.50 to .60, 2 min
#
# After a port restart a bond has no member to send on until LACP has formed
# the bundle again, a second or more. A release sent at once is dropped.
#
# What it holds Teraplane to:
#   - `delete interfaces bond0 dhcp` in the commit that adds a port: the
#     server logs the DHCPRELEASE of the address, once the bundle is back;
#   - a second port restart, committed while the release still waits, does
#     not lose it;
#   - the client, its address and its route are gone at the commit, not when
#     the release leaves.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-120}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e542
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
nsadd $T-x
vlink ${T}x $T-x eth0
cat >"$RUNDIR/teraplane.conf" <<EOF2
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
EOF2
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
bundled() { kbond_bundled $T-p pbond m0 && kbond_bundled $T-p pbond m1; }
expect_eventually "the bundle forms, both members" 15 bundled
expect_eventually "bond0 is bound" 30 dhcp_is "$SOCK" bond0 bound
a=$(dhcp_field "$SOCK" bond0 address); a=${a%/*}
expect_ping "the peer reaches the leased address, $a" $T-p "$a"

section "dhcp deleted in a commit that restarts the ports"
rc "$SOCK" set interfaces ${T}x driver afpacket >/dev/null
rc "$SOCK" delete interfaces bond0 dhcp >/dev/null
t0=$(date +%s%N)
expect_ok "commit" rc "$SOCK" commit
expect_show "show dhcp has no client, at once" "$SOCK" "no dhcp clients configured" -- show dhcp
rc "$SOCK" show routes | grep -q "^192\.0\.2\.0/24 \|^0\.0\.0\.0/0 " && fail "the lease's routes are still there: $(rc "$SOCK" show routes | grep "^192\.0\.2\.0/24 \|^0\.0\.0\.0/0 ")" || pass "the leased network and the default route are gone"
expect_eventually "the server logged the DHCPRELEASE of $a" 20 grep -q "DHCPRELEASE(.*) $a " "$DNSMASQ_LOG"
info "the release was logged $(( ($(date +%s%N) - t0) / 1000000 )) ms after the commit began"
expect_eventually "the bundle is back, both members" 15 bundled
[ "$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG")" = 1 ] && pass "one DHCPRELEASE, no more" || fail "$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG") DHCPRELEASEs"

section "a second port restart while the release waits: it still reaches the server"
expect_ok "set interfaces bond0 dhcp; commit" set_commit "$SOCK" set interfaces bond0 dhcp
expect_eventually "bond0 is bound again" 30 dhcp_is "$SOCK" bond0 bound
a=$(dhcp_field "$SOCK" bond0 address); a=${a%/*}
n=$(grep -c "DHCPRELEASE(.*) $a " "$DNSMASQ_LOG")
rc "$SOCK" delete interfaces ${T}x >/dev/null
rc "$SOCK" delete interfaces bond0 dhcp >/dev/null
expect_ok "commit: dhcp deleted, a port removed" rc "$SOCK" commit
expect_ok "set interfaces ${T}x driver afpacket; commit, at once" set_commit "$SOCK" set interfaces ${T}x driver afpacket
expect_eventually "the bundle is back, both members" 15 bundled
more_releases() { [ "$(grep -c "DHCPRELEASE(.*) $a " "$DNSMASQ_LOG")" -gt "$n" ]; }
expect_eventually "the server logged the DHCPRELEASE of $a" 20 more_releases
sleep 1
[ "$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG")" = 2 ] && pass "one DHCPRELEASE more, no more" || fail "$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG") DHCPRELEASEs in all, want 2"

section "stopped with SIGTERM while a release waits: the daemon does not wait for it"
expect_ok "set interfaces bond0 dhcp; commit" set_commit "$SOCK" set interfaces bond0 dhcp
expect_eventually "bond0 is bound again" 30 dhcp_is "$SOCK" bond0 bound
ip -n $T-p link set m0 down; ip -n $T-p link set m1 down
sleep 4
expect_ok "delete interfaces bond0 dhcp; commit, with no member bundled" set_commit "$SOCK" delete interfaces bond0 dhcp
PID=$LASTPID
t0=$(date +%s)
kill -TERM "$PID" 2>/dev/null
wait_for 10 bash -c "! kill -0 $PID 2>/dev/null" && pass "teraplane exited, $(($(date +%s) - t0)) s after SIGTERM" || fail "teraplane did not exit in 10 s"
finish
