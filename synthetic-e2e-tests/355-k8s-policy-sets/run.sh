#!/usr/bin/env bash
# 355 - shared prefix sets (docs/DESIGN-K8S-NETPOL.md P2). Policy programs
# reference reusable address sets by ID; endpoint churn (pods appearing and
# leaving a label set) is a membership PATCH that flips verdicts immediately
# and never recompiles a program. Also measures the control-plane cost of one
# membership delta through the full API -> mailbox path.
#
# Phases:
#   1. baseline: three pods, no policy, everything flows
#   2. set-referenced ingress: pod-b allows tcp/8080 from SET 100 = {pod-a};
#      pod-a works, pod-c blocked
#   3. churn: PATCH adds pod-c (works), PATCH removes pod-a (fresh conn
#      blocked) - membership-only updates
#   4. one set shared by TWO programs: set 200 gates tcp/7000 into BOTH
#      pod-a and pod-b; a single PATCH affects both
#   5. churn cost: 50 PATCH round-trips timed (API + mailbox barrier)
#
#   pods: a 10.44.0.10 / b 10.44.0.11 / c 10.44.0.12; hostgw 10.254.0.1/.2
source "$(dirname "$0")/../lib/common.sh"
T=e355
SOCK="$RUNDIR/$T.sock"
GW=169.254.1.1
PODA=10.44.0.10
PODB=10.44.0.11
PODC=10.44.0.12

section "Topology: hostgw + three pod-mode ephemeral ports"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}h { driver afpacket; address 10.254.0.2/30; }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.254.0.1; } } }
EOF
ip link del ${T}h 2>/dev/null
ip link add ${T}hk type veth peer name ${T}h
ethtool -K ${T}hk tx off rx off >/dev/null 2>&1
ethtool -K ${T}h tx off rx off >/dev/null 2>&1
ip addr add 10.254.0.1/30 dev ${T}hk
ip link set ${T}hk up; ip link set ${T}h up
ip link set ${T}h arp off
_LINK+=("${T}hk")
TERAPLANE_KUBECONFIG=/dev/null start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

mkpod() { # <name> <rootif> <ip>
	local ns="$T-$1" rootif="$2" ip="$3"
	nsadd "$ns"
	vlink "$rootif" "$ns" eth0
	ip link set "$rootif" arp off
	echo 0 >"/proc/sys/net/ipv4/conf/$rootif/forwarding" 2>/dev/null
	innns "$ns" ip addr add "$ip/32" dev eth0
	innns "$ns" ip route add $GW/32 dev eth0
	innns "$ns" ip route add default via $GW dev eth0 onlink
}
mkpod a p355a $PODA
mkpod b p355b $PODB
mkpod c p355c $PODC
api "$SOCK" -s -X POST http://teraplane/v1/ports/p355a -d "{\"podIP\":\"$PODA\",\"gateway\":\"$GW\"}" >/dev/null
api "$SOCK" -s -X POST http://teraplane/v1/ports/p355b -d "{\"podIP\":\"$PODB\",\"gateway\":\"$GW\"}" >/dev/null
api "$SOCK" -s -X POST http://teraplane/v1/ports/p355c -d "{\"podIP\":\"$PODC\",\"gateway\":\"$GW\"}" >/dev/null

tcp_ok() { innns "$1" bash -c "echo hi | timeout 3 nc -q 1 $2 $3" 2>/dev/null | grep -q pong; }
serve() { innns "$1" bash -c "echo pong | timeout 10 nc -l -p $2 -q 1 >/dev/null 2>&1" & sleep 0.4; }

section "phase 1: baseline (no policy)"
expect_ping "pod-a -> pod-b" $T-a $PODB
expect_ping "pod-c -> pod-b" $T-c $PODB

section "phase 2: pod-b ingress gated on SET 100 = {pod-a}"
api "$SOCK" -s -X PUT http://teraplane/v1/prefix-sets/100 -d "{\"prefixes\":[\"$PODA/32\"]}" >/dev/null
api "$SOCK" -s -X PUT http://teraplane/v1/ports/p355b/policy -d '{
  "hasIngress": true,
  "ingress": [ {"peerSet":100,"proto":6,"portLo":8080,"portHi":8080} ]
}' >/dev/null
serve $T-b 8080
expect_ok "set member pod-a -> pod-b tcp/8080" tcp_ok $T-a $PODB 8080
serve $T-b 8080
expect_fail "non-member pod-c blocked" tcp_ok $T-c $PODB 8080

section "phase 3: membership churn (PATCH, no program recompile)"
api "$SOCK" -s -X PATCH http://teraplane/v1/prefix-sets/100 -d "{\"add\":[\"$PODC/32\"]}" >/dev/null
serve $T-b 8080
expect_ok "pod-c allowed right after set add" tcp_ok $T-c $PODB 8080
api "$SOCK" -s -X PATCH http://teraplane/v1/prefix-sets/100 -d "{\"remove\":[\"$PODA/32\"]}" >/dev/null
serve $T-b 8080
expect_fail "pod-a fresh connection blocked after set remove" tcp_ok $T-a $PODB 8080
serve $T-b 8080
expect_ok "pod-c still allowed (unaffected by pod-a's removal)" tcp_ok $T-c $PODB 8080

section "phase 4: ONE set shared by two programs"
api "$SOCK" -s -X PUT http://teraplane/v1/prefix-sets/200 -d "{\"prefixes\":[\"$PODC/32\"]}" >/dev/null
RULE='{"hasIngress":true,"ingress":[{"peerSet":200,"proto":6,"portLo":7000,"portHi":7000}]}'
api "$SOCK" -s -X PUT http://teraplane/v1/ports/p355a/policy -d "$RULE" >/dev/null
api "$SOCK" -s -X PUT http://teraplane/v1/ports/p355b/policy -d "$RULE" >/dev/null
serve $T-a 7000
expect_ok "set member pod-c -> pod-a tcp/7000" tcp_ok $T-c $PODA 7000
serve $T-b 7000
expect_ok "set member pod-c -> pod-b tcp/7000" tcp_ok $T-c $PODB 7000
api "$SOCK" -s -X PATCH http://teraplane/v1/prefix-sets/200 -d "{\"remove\":[\"$PODC/32\"]}" >/dev/null
serve $T-a 7000
expect_fail "single PATCH blocks pod-c at pod-a" tcp_ok $T-c $PODA 7000
serve $T-b 7000
expect_fail "single PATCH blocks pod-c at pod-b" tcp_ok $T-c $PODB 7000

section "phase 5: churn cost (50 PATCH round-trips through API + mailbox)"
S=$(date +%s%N)
for i in $(seq 1 50); do
	api "$SOCK" -s -X PATCH http://teraplane/v1/prefix-sets/100 -d "{\"add\":[\"10.60.0.$((i % 250))/32\"]}" >/dev/null
done
E=$(date +%s%N)
AVG_US=$(( (E - S) / 50 / 1000 ))
echo "  churn: 50 membership deltas, avg ${AVG_US}us per PATCH round-trip"
[ "$AVG_US" -lt 50000 ] && pass "membership delta under 50ms (${AVG_US}us)" || fail "membership delta too slow (${AVG_US}us)"

# observability + cleanup
api "$SOCK" -s http://teraplane/v1/prefix-sets | grep -q '"id":100' && pass "GET /v1/prefix-sets lists set 100" || fail "set 100 missing from list"
api "$SOCK" -s -X DELETE http://teraplane/v1/prefix-sets/100 >/dev/null
api "$SOCK" -s http://teraplane/v1/prefix-sets | grep -q '"id":100' && fail "set 100 still listed after DELETE" || pass "DELETE removes set from the table"

finish
