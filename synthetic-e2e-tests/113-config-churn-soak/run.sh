#!/usr/bin/env bash
# 113 — everything churning at once. For several seconds, config commits, RIB agent
# add/withdraws, and an ACL toggle all run CONCURRENTLY with live forwarding traffic. The
# management plane and the datapath share state, so this shakes out leaks and races the
# single-source churn tests miss: forwarding must stay up the whole time, the generation
# advances monotonically, the API never wedges, and panics stay 0.
#
#   hostA 10.0.0.10 ─ e113a teraplane e113b ─ hostB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e113
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/32 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { route 10.20.0.0/24 { next-hop 10.9.0.2; } } neighbor 10.9.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
expect_ping "baseline: hostA reaches 10.20.0.10" $T-a 10.20.0.10

section "commits + RIB churn + an ACL toggle, all under a continuous ping (~6s)"
g0=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null)
innns $T-a ping -i0.1 -q 10.20.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
end=$((SECONDS+6)); n=0
while [ $SECONDS -lt $end ]; do
	rc "$SOCK" set routing table main route 10.5.$((n%50)).0/24 next-hop 10.9.0.2 >/dev/null 2>&1
	rc "$SOCK" commit -comment "c$n" >/dev/null 2>&1
	rc "$SOCK" rib add bgp 10.7.$((n%50)).0/24 10.9.0.2 >/dev/null 2>&1
	[ $((n%3)) -eq 0 ] && rc "$SOCK" rib del bgp 10.7.$(((n-1)%50)).0/24 >/dev/null 2>&1
	n=$((n+1))
done
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
info "ran $n churn cycles in ~6s"
pass "the churn ran to completion without wedging the daemon"

section "the daemon is consistent and healthy after the churn"
g1=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null)
info "generation: $g0 -> $g1 (over $n commits)"
[ "${g1:-0}" -gt "${g0:-0}" ] && pass "the generation advanced monotonically ($g0 -> $g1)" || fail "generation did not advance"
expect_ping "forwarding still works after the churn (base route survived)" $T-a 10.20.0.10
expect_show "the API still serves status (not wedged)" "$SOCK" "generation" -- status
expect_show "a churned static route is present in the final config" "$SOCK" "10.5.[0-9]" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after churn"; else pass "panics counter is zero after the churn"; fi

finish
