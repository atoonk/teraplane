#!/usr/bin/env bash
# 457 - routes imported through a linux-cp twin leave with the twin.
#
# Linux drops a device's routes when the device goes away, and for IPv4 it does
# so without one RTM_DELROUTE. The listener that would have carried the
# withdrawals was stopped before the TAPs were deleted anyway, so the RIB kept
# every route the daemons had installed:
#
#   * `linux-cp` removed by commit: the twin left, its routes stayed ACTIVE and
#     kept forwarding (30/30 transit pings 50 s later on the 10G walk).
#   * any rebuild (host-if rename, a linux-cp change elsewhere): a route the
#     daemon withdrew while the TAPs were down was never withdrawn here.
#   * `ip link del` of the twin by hand: same, until the daemon restarted.
#
#   peer 10.0.1.10 ── e457w  teraplane ── lcp-e457w (the routes are put on it here,
#                                     standing in for FRR or BIRD)
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-150}"
source "$(dirname "$0")/../lib/common.sh"
T=e457
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

section "Topology"
nsadd $T-w
vlink ${T}w $T-w eth0
innns $T-w ip addr add 10.0.1.10/24 dev eth0

mkconf() { # <linux-cp stanza>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}w { driver afpacket; address 10.0.1.1/24; $1 }
}
routing { table main { } }
EOF
}
commit_conf() {
	local body
	body=$(python3 -c 'import json,sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$RUNDIR/teraplane.conf")
	api "$SOCK" -X PUT -H 'Content-Type: application/json' -d "$body" http://localhost/v1/config/candidate >/dev/null
	api "$SOCK" -X POST http://localhost/v1/config/commit >/dev/null
}
lcp_rows() { rc "$SOCK" show rib | awk '$2=="lcp" || $2=="lcp-static"' | wc -l; }
install_routes() { # <twin>
	ip route replace 203.0.113.0/24 via 10.0.1.10 dev "$1" proto bird
	ip route replace 198.51.100.0/24 via 10.0.1.10 dev "$1" proto static
}
expect_imported() { # <desc>
	expect_eventually "$1: both routes imported (lcp + lcp-static)" 10 \
		bash -c "[ \"\$($TERACTL -socket $SOCK show rib | awk '\$2==\"lcp\" || \$2==\"lcp-static\"' | wc -l)\" = 2 ]"
}
expect_withdrawn() { # <desc>
	expect_eventually "$1: no lcp route left in the RIB" 10 \
		bash -c "[ \"\$($TERACTL -socket $SOCK show rib | awk '\$2==\"lcp\" || \$2==\"lcp-static\"' | wc -l)\" = 0 ]"
}

mkconf "linux-cp on;"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not start"; finish; exit 1; }
expect_eventually "twin lcp-${T}w exists" 15 ip link show lcp-${T}w

section "1. linux-cp removed by commit"
install_routes lcp-${T}w
expect_imported "boot"
mkconf ""
commit_conf
expect_eventually "the twin is gone" 15 bash -c "! ip link show lcp-${T}w >/dev/null 2>&1"
expect_withdrawn "after removing linux-cp"
rc "$SOCK" show route 203.0.113.1 2>&1 | grep -q lcp \
	&& fail "show route still resolves 203.0.113.1 via lcp" || pass "show route no longer picks lcp"

section "2. a rebuild (host-if rename) re-imports only what Linux holds"
mkconf "linux-cp on;"
commit_conf
expect_eventually "twin back" 15 ip link show lcp-${T}w
expect_withdrawn "a fresh twin carries nothing yet"
install_routes lcp-${T}w
expect_imported "on the fresh twin"
mkconf "linux-cp { host-if w457; }"
commit_conf
expect_eventually "renamed twin w457 exists" 15 ip link show w457
expect_withdrawn "after the rename (the old device took its routes with it)"
install_routes w457
expect_imported "on the renamed twin"

section "3. the twin deleted by hand"
ip link del w457
expect_withdrawn "after ip link del of the twin"

section "4. a rebuild still re-imports routes Linux kept (ListExisting)"
mkconf "linux-cp on;"
commit_conf
expect_eventually "twin back" 15 ip link show lcp-${T}w
install_routes lcp-${T}w
expect_imported "before an unrelated port restart"
# An unrelated port added: the runner restarts, the topology does not move, so
# the TAPs are kept and their routes must stay.
ip link add ${T}x type veth peer name ${T}xb; ip link set ${T}x up; ip link set ${T}xb up
_LINK+=("${T}x")
mkconf "linux-cp on; } ${T}x { driver afpacket; address 10.0.9.1/24;"
commit_conf
sleep 2
expect_imported "after a port restart that kept the twin"

section "5. labels and neighbours learned through a twin deleted by hand"
modprobe mpls_router 2>/dev/null
if [ -e /proc/sys/net/mpls/platform_labels ]; then
	sysctl -qw net.mpls.platform_labels=1048575
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}w { driver afpacket; address 10.0.1.1/24; linux-cp on; }
}
routing { table main { } }
mpls { interface ${T}w; }
EOF
	commit_conf
	expect_eventually "twin back with mpls on" 15 ip link show lcp-${T}w
	sleep 1
	ip -f mpls route add 17001 as 17002 via inet 10.0.1.10 dev lcp-${T}w
	ping -c1 -W2 -I lcp-${T}w 10.0.1.10 >/dev/null 2>&1   # resolve the peer on the twin
	expect_show "label 17001 imported" "$SOCK" "17001.*swap.*17002" -- show mpls
	expect_show "the peer is an lcp neighbour" "$SOCK" "10.0.1.10.*lcp" -- show neighbors
	ip link del lcp-${T}w
	expect_eventually "label 17001 withdrawn after ip link del" 10 \
		bash -c "! $TERACTL -socket $SOCK show mpls | grep -qE '^ *17001'"
	expect_eventually "the twin's neighbour withdrawn after ip link del" 10 \
		bash -c "! $TERACTL -socket $SOCK show neighbors | grep 10.0.1.10 | grep -qi lcp"
else
	info "no kernel MPLS: section 5 skipped"
fi

finish
