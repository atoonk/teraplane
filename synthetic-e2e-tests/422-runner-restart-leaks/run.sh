#!/usr/bin/env bash
# 422 — a port restart must not leak the runner it replaced.
#
# Every forces-replace commit stops the old runner and builds a new one. What
# Start launches in the background therefore has to be joined by Stop, and it
# was not: the flow sweeper ticked on at 1 Hz forever, holding the retired flow
# table and fanning out into stopped workers. One leaked goroutine per commit,
# for the life of the daemon. Classification leaked too, in a way Go tooling
# cannot see at all -- one native nDPI detection module per worker, on the C
# heap.
#
# Nothing observes this from the outside: the old runner is unreachable, so the
# router keeps forwarding correctly while its footprint grows with every commit.
# Counting goroutines across repeated restarts is the only thing that shows it,
# which is why pprof is enabled here.
#
#   host 10.0.0.10 ── e422l  teraplane  e422w ── peer 10.0.1.10
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-240}"
source "$(dirname "$0")/../lib/common.sh"
T=e422
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
PPROF=127.0.0.1:16422
mkdir -p "$STATE"

section "Topology, with flow tracking on (that is what starts the sweeper)"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0
vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0
innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 10.0.1.10/24 dev eth0
innns $T-w ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; flows { enable; max-flows 4096; } }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; }
    ${T}w { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF

# start_teraplane does not take extra flags, so run the daemon directly with pprof.
LASTLOG="$SOCK.log"
"$TERAPLANE" -config "$RUNDIR/teraplane.conf" -socket "$SOCK" -state-dir "$STATE" \
	-debug-addr "$PPROF" -log-level info >"$LASTLOG" 2>&1 &
_PIDS+=("$!")
for i in $(seq 1 60); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { fail "teraplane never came up"; finish; exit 1; }
sleep 0.5

expect_ping "baseline: the box forwards" $T-l 10.0.1.10

goroutines() { curl -s "http://$PPROF/debug/pprof/goroutine?debug=1" | sed -n '1s/.*total \([0-9]*\).*/\1/p'; }
G0=$(goroutines)
if [ -z "$G0" ]; then fail "could not read the goroutine count from pprof"; finish; exit 1; fi
info "goroutines after boot: $G0"

# churn <n> — n commits that each force a port restart.
#
# Each one ADDS an interface. Alternating one interface in and out would be the
# obvious way to churn a fixed pair, but a commit PERSISTS the active config
# back to the -config file, so a script that re-reads its own two config files
# starts feeding the daemon post-commit content and every other commit becomes
# "No changes" -- the leak then never gets a chance to happen and the scenario
# reports a comfortable green. Building each config fresh here sidesteps that,
# and every commit is checked below for an actual port restart so the count of
# restarts is real rather than assumed.
CHURNED=0
churn() {
	local n="$1" i j body resp
	for i in $(seq 1 "$n"); do
		CHURNED=$((CHURNED + 1))
		{
			echo "system { hostname $T; flows { enable; max-flows 4096; } }"
			echo "interfaces {"
			echo "    ${T}l { driver afpacket; address 10.0.0.1/24; }"
			echo "    ${T}w { driver afpacket; address 10.0.1.1/24; }"
			for j in $(seq 1 "$CHURNED"); do
				echo "    ${T}c$j { driver afpacket; address 10.$j.9.1/24; }"
			done
			echo "}"
			echo "routing { table main { } }"
		} >"$RUNDIR/c.conf"
		body=$(python3 -c 'import json,sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$RUNDIR/c.conf")
		api "$SOCK" -X PUT -H 'Content-Type: application/json' -d "$body" http://localhost/v1/config/candidate >/dev/null
		resp=$(api "$SOCK" -X POST http://localhost/v1/config/commit)
		echo "$resp" | grep -q '"portRestart":true' || {
			fail "churn commit $CHURNED did not restart ports: $resp"
			return 1
		}
	done
}

# Pre-create the veths the churn will add, so each commit only restarts ports
# rather than failing to open a device.
MAXC=14
for j in $(seq 1 $MAXC); do
	ip link del ${T}c$j 2>/dev/null
	ip link add ${T}c$j type veth peer name ${T}p$j
	ip link set ${T}c$j up; ip link set ${T}p$j up
	_LINK+=("${T}c$j")
done

section "Warm-up churn, then measure"
# One round first: the first restart settles one-off runtime goroutines that
# would otherwise read as a leak.
churn 2 || { finish; exit 1; }
sleep 2
G1=$(goroutines)
info "goroutines after warm-up: $G1"

section "10 more port restarts"
CYCLES=10
churn $CYCLES || { finish; exit 1; }
# The sweeper ticks at 1 Hz; give a leaked one time to be running and a joined
# one time to be reaped.
sleep 3
G2=$(goroutines)
info "goroutines after $CYCLES more restarts: $G2"

GREW=$((G2 - G1))
# One leaked sweeper per restart would show as >= CYCLES extra goroutines.
# Allow slack for runtime bookkeeping and in-flight HTTP handlers.
if [ "$GREW" -lt "$CYCLES" ]; then
	pass "goroutines grew by only $GREW across $CYCLES port restarts ($G1 -> $G2)"
else
	fail "goroutines grew by $GREW across $CYCLES port restarts ($G1 -> $G2): a background task is outliving its runner"
fi

section "And the box still forwards after all that churn"
expect_eventually "forwarding survives repeated port restarts" 20 \
	ip netns exec $T-l ping -c1 -W2 10.0.1.10

finish
