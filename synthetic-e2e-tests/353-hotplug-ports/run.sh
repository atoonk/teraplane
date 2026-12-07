#!/usr/bin/env bash
# 353 - ephemeral port hot-plug (docs/DESIGN-K8S-CNI.md M0). A running daemon
# attaches and detaches ports at pod-churn rate WITHOUT disturbing traffic on
# other interfaces -- the property Kubernetes pod wiring requires and the
# config commit path (stop-the-world port restart) cannot provide.
#
# Phases:
#   1. bystander gate: continuous traffic hostA->hostB across two CONFIG
#      interfaces while ~10 attach/detach per second churn ephemeral veth
#      ports. Bystander loss MUST be 0 -- the M0 go/no-go gate.
#   2. function: an attached port actually forwards (ping the "pod" peer).
#   3. id reuse: hundreds of cycles must not leak (GET /v1/ports empty after).
#   4. restart replay: a config commit that forces a port restart re-attaches
#      live ephemeral ports; their traffic recovers.
#   5. daemon restart: the ports attached when the daemon stops are back when
#      it starts again, with nobody attaching them. A port whose interface
#      was deleted, or deleted and created again under the same name, is not.
#
#   hostA 10.0.0.2 --e353a[cfg]-- teraplane --e353b[cfg]-- hostB 10.1.0.2
#                                   \-- podN (ephemeral, 10.200.N.1/30, peer .2)
source "$(dirname "$0")/../lib/common.sh"
T=e353
SOCK="$RUNDIR/$T.sock"

section "Topology: two config interfaces + continuous bystander traffic"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.1.0.2/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
# A state directory: the port registry is kept there (phase 5).
mkdir -p "$RUNDIR/state"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
# lab: keep the root-ns kernel off the dataplane veth root-ends so only teraplane
# forwards (the CNI shim does this per veth: forwarding=0 / arp off; see
# docs/DESIGN-K8S-CNI.md 5.5).
ip link set ${T}a arp off 2>/dev/null; ip link set ${T}b arp off 2>/dev/null
expect_ping "bystander path up before churn" $T-a 10.1.0.2

# pod-side helper: create a veth whose peer lives in a pod-style netns
podns() { echo "$T-p$1"; }
mkpod() { # <i> -> creates pod$i (root end) + netns with 10.200.$((i%250)).2/30
    local i=$1
    local sub=$((i % 250)) # NOTE: must be its own statement -- `local i=$1 sub=$((i%250))`
    nsadd "$(podns $i)" >/dev/null 2>&1
    vlink "pod$i" "$(podns $i)" eth0 >/dev/null 2>&1
    ip link set "pod$i" arp off 2>/dev/null   # kernel off the dataplane veth (CNI shim's job)
    innns "$(podns $i)" ip addr add 10.200.$sub.2/30 dev eth0
    innns "$(podns $i)" ip route add default via 10.200.$sub.1 2>/dev/null
}
rmpod() { local i=$1; ip link del "pod$i" 2>/dev/null; ip netns del "$(podns $i)" 2>/dev/null; }
attach() { # <i>
    local i=$1
    local sub=$((i % 250))
    api "$SOCK" -s -X POST http://teraplane/v1/ports/pod$i -d "{\"address\":\"10.200.$sub.1/30\"}"
}
detach() { api "$SOCK" -s -X DELETE http://teraplane/v1/ports/pod$1; }

section "phase 1+2: churn ~10 ports/sec under bystander traffic (the gate)"
innns $T-a ping -i 0.01 -c 1500 -W 2 10.1.0.2 >"$RUNDIR/bystander.out" 2>&1 &
BYS=$!
CYCLES=120
FWD_OK=0
t0=$(date +%s%N)
for i in $(seq 1 $CYCLES); do
    mkpod $i
    attach $i >/dev/null
    if [ $((i % 20)) -eq 0 ]; then
        # spot-check forwarding through a hot port. -c4: the first two pings
        # warm the two glean ARPs (teraplane->hostA and teraplane->pod); ping exits 0
        # if ANY reply arrives.
        if innns "$(podns $i)" ping -c4 -i 0.2 -W1 10.0.0.2 >/dev/null 2>&1; then FWD_OK=$((FWD_OK+1)); fi
    fi
    detach $i >/dev/null
    rmpod $i
done
t1=$(date +%s%N)
rate=$(awk "BEGIN{printf \"%.1f\", $CYCLES/( ($t1-$t0)/1e9 )}")
wait $BYS
loss=$(grep -oE "[0-9.]+% packet loss" "$RUNDIR/bystander.out" | grep -oE "^[0-9.]+")
recv=$(grep -oE "[0-9]+ received" "$RUNDIR/bystander.out" | awk '{print $1}')
info "churned $CYCLES attach/detach cycles at $rate/sec; bystander: $recv received, ${loss}% loss"
awk "BEGIN{exit !($rate >= 5)}" && pass "churn rate $rate/sec (>= 5/sec)" || fail "churn too slow: $rate/sec"
[ "${loss:-100}" = "0" ] && pass "ZERO bystander loss during churn (the M0 gate)" || fail "bystander lost ${loss}% during churn"
[ "$FWD_OK" -ge 5 ] && pass "hot-attached ports forward ($FWD_OK/6 spot-checks)" || fail "hot ports not forwarding ($FWD_OK/6)"

section "phase 3: nothing leaks"
n=$(api "$SOCK" -s http://teraplane/v1/ports | python3 -c "import json,sys; d=json.load(sys.stdin)['result']; print(len(d) if d else 0)")
[ "$n" = "0" ] && pass "GET /v1/ports empty after churn" || fail "$n ephemeral ports leaked"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panicked during churn"; else pass "no panics during churn"; fi
expect_ping "bystander path still healthy after churn" $T-a 10.1.0.2

section "phase 4: config-commit port restart replays live ephemeral ports"
mkpod 200; attach 200 >/dev/null
mkpod 201; attach 201 >/dev/null
innns "$(podns 200)" ping -c3 -i 0.2 -W1 10.0.0.2 >/dev/null 2>&1  # warm both glean ARPs
innns "$(podns 201)" ping -c3 -i 0.2 -W1 10.0.0.2 >/dev/null 2>&1
expect_ping "ephemeral pod200 forwards before restart" "$(podns 200)" 10.0.0.2
# adding a config interface forces the stop-the-world port-restart path
nsadd $T-c; vlink ${T}c $T-c eth0; innns $T-c ip addr add 10.2.0.2/24 dev eth0
rc "$SOCK" set interfaces ${T}c driver afpacket >/dev/null 2>&1
rc "$SOCK" set interfaces ${T}c address 10.2.0.1/24 >/dev/null 2>&1
rc "$SOCK" commit >/dev/null 2>&1 && pass "commit with a new config interface applied (port restart)" || fail "commit failed"
ok=""; for i in $(seq 1 20); do innns "$(podns 200)" ping -c3 -i 0.2 -W1 10.0.0.2 >/dev/null 2>&1 && { ok=1; break; }; sleep 0.3; done
[ -n "$ok" ] && pass "ephemeral pod200 REPLAYED across the port restart (traffic recovered)" || fail "pod200 dead after restart"
innns "$(podns 201)" ping -c3 -i 0.2 -W1 10.0.0.2 >/dev/null 2>&1 && pass "ephemeral pod201 replayed too" || fail "pod201 dead after restart"
n=$(api "$SOCK" -s http://teraplane/v1/ports | python3 -c "import json,sys; d=json.load(sys.stdin)['result']; print(len(d) if d else 0)")
[ "$n" = "2" ] && pass "registry intact across restart (2 ports listed)" || fail "registry wrong after restart: $n"
detach 200 >/dev/null; rmpod 200; detach 201 >/dev/null; rmpod 201

section "phase 5: a daemon restart brings the attached ports back"
ports() { api "$SOCK" -s http://teraplane/v1/ports | python3 -c "import json,sys; d=json.load(sys.stdin)['result'] or []; print(' '.join(sorted(p['name'] for p in d)))"; }
podping() { local i; for i in $(seq 1 "${2:-1}"); do innns "$(podns $1)" ping -c3 -i 0.2 -W1 10.0.0.2 >/dev/null 2>&1 && return 0; sleep 0.3; done; return 1; }
for i in 300 301 302 303; do mkpod $i; attach $i >/dev/null; done
podping 300 5 && pass "pod300 forwards before the daemon restart" || fail "pod300 does not forward before the restart"
podping 303 5 && pass "pod303 forwards before the daemon restart" || fail "pod303 does not forward before the restart"
[ "$(ports)" = "pod300 pod301 pod302 pod303" ] && pass "four ports attached" || fail "ports before the restart: $(ports)"
grep -q '"pod300"' "$RUNDIR/state/ports.json" 2>/dev/null && pass "the registry is on disk" || fail "no registry file in the state directory"

# SIGKILL: the registry must already be on disk, not written on the way out.
kill -9 "$LASTPID"; wait "$LASTPID" 2>/dev/null
rm -f "$SOCK"
# While the daemon is down: pod301 is deleted, pod302 is deleted and a new
# interface takes its name. Neither is the port that was attached.
rmpod 301
rmpod 302; mkpod 302
if podping 300; then fail "pod300 forwards with no daemon running (the lab is not testing the daemon)"; else pass "pod300 is cut off while the daemon is down"; fi
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane restart"; finish; exit 1; }

restored() { ports | grep -q pod300; }
wait_for 10 restored   # the restore runs right after the socket appears
got=$(ports)
[ "$got" = "pod300 pod303" ] && pass "pod300 and pod303 are back, with nobody attaching them" || fail "ports after the daemon restart: '$got', want 'pod300 pod303'"
podping 300 20 && pass "pod300 forwards again after the daemon restart" || fail "pod300 dead after the daemon restart"
podping 303 20 && pass "pod303 forwards again after the daemon restart" || fail "pod303 dead after the daemon restart"
grep -q 'hot-plugged port not restored.*port=pod301.*the interface is gone' "$LASTLOG" \
    && pass "pod301 (interface deleted) is not restored, and the log says why" || fail "no log line for pod301"
grep -q 'hot-plugged port not restored.*port=pod302.*not the one the port was attached to' "$LASTLOG" \
    && pass "pod302 (same name, another interface) is not restored, and the log says why" || fail "no log line for pod302"
if podping 302; then fail "the new pod302 forwards without ever being attached"; else pass "the new pod302 does not forward until it is attached"; fi
attach 302 >/dev/null
podping 302 10 && pass "pod302 forwards once it is attached" || fail "pod302 dead after attach"
# The owner asking again for a port that was restored is told it is done.
attach 300 | grep -q '"status":200' && pass "attaching a restored port again succeeds" || fail "re-attach of a restored port refused: $(attach 300)"
got=$(python3 -c "import json; print(' '.join(sorted(p['name'] for p in json.load(open('$RUNDIR/state/ports.json'))['ports'])))")
[ "$got" = "pod300 pod302 pod303" ] && pass "the registry on disk matches what is attached" || fail "registry on disk: '$got'"
for i in 300 302 303; do detach $i >/dev/null; rmpod $i; done
got=$(python3 -c "import json; print(len(json.load(open('$RUNDIR/state/ports.json'))['ports']))")
[ "$got" = "0" ] && pass "the registry is empty after the last detach" || fail "registry still holds $got ports"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management wedged"
finish
