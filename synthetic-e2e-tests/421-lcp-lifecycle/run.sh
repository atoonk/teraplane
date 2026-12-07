#!/usr/bin/env bash
# 421 — linux-cp has a lifecycle, not just a boot.
#
# The Linux Control Plane mirrors an interface to a TAP so an unmodified FRR or
# BIRD can run on it. Everything about that was boot-only:
#
#   * LinuxCP was in neither the port diff nor the logical diff, so adding,
#     renaming or removing one produced an EMPTY PLAN and a commit that
#     reported success while doing nothing. An empty plan for a real edit is
#     the worst shape available: the operator is told it worked.
#
#   * StartLinuxCP short-circuited forever after the first call, so even a
#     coincidental port restart never created a TAP for a newly added
#     interface, and removing linux-cp never tore one down.
#
#   * The TAP inject pump captured one runner for its lifetime. After a port
#     restart every frame the routing daemon transmitted went to the STOPPED
#     runner: the TAP stays up, the daemon sees no error, and nothing reaches
#     the wire. That is the failure this lab is really shaped around.
#
#   host 10.0.0.10 ── e421l  teraplane  e421w ── peer 10.0.1.10
#                             │
#                          lcp-e421w (TAP; what FRR would run on)
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-180}"
source "$(dirname "$0")/../lib/common.sh"
T=e421
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
mkdir -p "$STATE"

section "Topology"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0
vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0
innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 10.0.1.10/24 dev eth0
innns $T-w ip route add default via 10.0.1.1

# mkconf <lcp-stanza-for-e421w>
mkconf() {
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; }
    ${T}w { driver afpacket; address 10.0.1.1/24; $1 }
}
routing { table main { } }
EOF
}

commit_file() { # <conf> -> prints the commit response
	local body
	body=$(python3 -c 'import json,sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$1")
	api "$SOCK" -X PUT -H 'Content-Type: application/json' -d "$body" http://localhost/v1/config/candidate >/dev/null
	api "$SOCK" -X POST http://localhost/v1/config/commit
}

plan_len() { api "$SOCK" http://localhost/v1/config/diff | tr -d '[:space:]' | wc -c; }

mkconf ""
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not start"; finish; exit 1; }
expect_ping "baseline: host reaches the peer through the router" $T-l 10.0.1.10

section "1. Adding linux-cp produces a plan, and the TAP appears"
mkconf "linux-cp on;"
BODY=$(python3 -c 'import json,sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$RUNDIR/teraplane.conf")
api "$SOCK" -X PUT -H 'Content-Type: application/json' -d "$BODY" http://localhost/v1/config/candidate >/dev/null
DIFF=$(api "$SOCK" http://localhost/v1/config/diff)
echo "$DIFF" | grep -qi 'linux-cp\|portRestart\|interface' \
	&& pass "adding linux-cp produced a non-empty plan" \
	|| fail "EMPTY PLAN for a linux-cp add (the commit would report success and do nothing): $DIFF"
api "$SOCK" -X POST http://localhost/v1/config/commit >/dev/null
expect_eventually "the TAP lcp-${T}w exists after the commit" 15 \
	ip link show lcp-${T}w

section "2. TAP -> wire works (the inject direction)"
# The TAP already carries the interface's own address (StartLinuxCP mirrors it),
# so ping straight from it. This is the direction the captured-runner bug broke,
# and it breaks SILENTLY: the TAP stays up and the daemon logs nothing.
CAP1="$RUNDIR/$T-inject-before.pcap"
capture $T-w eth0 "icmp" "$CAP1"
INJ_BEFORE=0
ping -c 2 -W 2 -I lcp-${T}w 10.0.1.10 >/dev/null 2>&1 && INJ_BEFORE=1
stop_capture
[ "$INJ_BEFORE" = 1 ] \
	&& pass "a ping sourced on the TAP is answered (TAP -> wire -> peer -> back)" \
	|| fail "the TAP could not reach the peer at all"
pcap_has "the injected frame was seen on the wire" "$CAP1" "10.0.1.1 > 10.0.1.10"

# Transit through the box needs the punted ARP to be answered on the TAP and
# imported back, so assert it here too -- it is the state the restart must keep.
expect_eventually "transit forwarding works with linux-cp on" 20 \
	ip netns exec $T-l ping -c1 -W2 10.0.1.10

section "3. The same, AFTER a port restart"
# Adding an interface is forces-replace, so the runner is rebuilt. The TAP
# survives; the questions are whether the inject pump still points at the LIVE
# runner, and whether the neighbours imported from the TAP survive with it.
cat >"$RUNDIR/teraplane2.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; }
    ${T}w { driver afpacket; address 10.0.1.1/24; linux-cp on; }
    ${T}x { driver afpacket; address 10.0.9.1/24; }
}
routing { table main { } }
EOF
ip link del ${T}x 2>/dev/null
ip link add ${T}x type veth peer name ${T}xb
ip link set ${T}x up; ip link set ${T}xb up
_LINK+=("${T}x")
COMMIT=$(commit_file "$RUNDIR/teraplane2.conf")
echo "$COMMIT" | grep -q '"portRestart":true' \
	&& pass "the commit restarted ports (forces-replace)" \
	|| fail "expected a port restart: $COMMIT"

CAP2="$RUNDIR/$T-inject-after.pcap"
capture $T-w eth0 "icmp" "$CAP2"
INJ_AFTER=0
ping -c 2 -W 2 -I lcp-${T}w 10.0.1.10 >/dev/null 2>&1 && INJ_AFTER=1
stop_capture
# THE assertion of this lab. Before the fix the pump still held the runner it
# captured at boot, so these frames went to a stopped runner: nothing on the
# wire, no error anywhere, and a routing daemon that thinks it is transmitting.
[ "$INJ_AFTER" = 1 ] \
	&& pass "the TAP STILL reaches the peer after a runner restart" \
	|| fail "TAP -> wire is dead after a runner restart (frames went to the stopped runner)"
pcap_has "the injected frame was still seen on the wire" "$CAP2" "10.0.1.1 > 10.0.1.10"

# And the neighbours imported from the TAP must come back with it. The netlink
# listener is level-triggered on CHANGES, and Linux still holds the entry
# REACHABLE, so nothing re-announces it; without an explicit resync the
# next-hop stays incomplete and the box quietly stops forwarding.
expect_eventually "transit forwarding survives the port restart" 20 \
	ip netns exec $T-l ping -c1 -W2 10.0.1.10

section "4. Removing linux-cp produces a plan, and the TAP goes away"
mkconf ""
BODY=$(python3 -c 'import json,sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$RUNDIR/teraplane.conf")
api "$SOCK" -X PUT -H 'Content-Type: application/json' -d "$BODY" http://localhost/v1/config/candidate >/dev/null
DIFF=$(api "$SOCK" http://localhost/v1/config/diff)
echo "$DIFF" | grep -qi 'linux-cp\|portRestart\|interface' \
	&& pass "removing linux-cp produced a non-empty plan" \
	|| fail "EMPTY PLAN for a linux-cp remove: $DIFF"
api "$SOCK" -X POST http://localhost/v1/config/commit >/dev/null
expect_eventually "the TAP lcp-${T}w is gone after the commit" 15 \
	bash -c "! ip link show lcp-${T}w >/dev/null 2>&1"

finish
