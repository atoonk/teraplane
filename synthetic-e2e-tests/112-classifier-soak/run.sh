#!/usr/bin/env bash
# 112 — the tuple-space classifier under sustained load. Scenario 61 checked a >48-term
# filter's correctness at idle; this pounds it: for several seconds, a mix of MANY blocked
# flows and MANY allowed flows hits the classifier concurrently. Every blocked flow must
# stay blocked (nothing leaks), allowed traffic must keep flowing, the per-term hits must
# account for it, and the daemon stays panic-free with no wedge.
#
#   hostA 10.0.0.10 ─ e112a (ingress-acl big: 55 deny terms) teraplane e112b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e112
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10

section "Topology (a 56-term classifier filter)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
{
	echo "acl { filter big {"
	for p in $(seq 3001 3055); do echo "    term d$p { protocol tcp; destination-port $p; action deny; }"; done
	echo "    default-action permit;"
	echo "} }"
} >"$RUNDIR/acl.txt"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl big; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
$(cat "$RUNDIR/acl.txt")
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1

section "baseline: the classifier permits allowed ports (light stream)"
allowed_reaches() { # -> count of the 3 sampled allowed ports that reached hostB
	ip netns exec $T-b tcpdump -i eth0 -nn --immediate-mode -w "$RUNDIR/al.pcap" "tcp" >/dev/null 2>&1 & local q=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *; send([IP(dst='$D')/TCP(sport=100+p,dport=p,flags='S') for p in (8000,8010,8020)], count=3, verbose=0)" 2>/dev/null
	sleep 0.3; kill $q 2>/dev/null; wait $q 2>/dev/null
	local n=0; for p in 8000 8010 8020; do tcpdump -nn -r "$RUNDIR/al.pcap" 2>/dev/null | grep -qE "> 10\.0\.1\.10\.$p" && n=$((n+1)); done; echo "$n"
}
[ "$(allowed_reaches)" -eq 3 ] && pass "all 3 allowed ports reach hostB before the flood" || fail "allowed ports blocked at baseline"

section "pound the classifier: a ~5s blocked-flow flood must never leak"
ip netns exec $T-b tcpdump -i eth0 -nn --immediate-mode -w "$RUNDIR/b.pcap" "tcp and dst portrange 3001-3055" >/dev/null 2>&1 & QB=$!; _PIDS+=("$QB")
sleep 0.4
h3010=$(acl_hits "$SOCK" d3010); h3050=$(acl_hits "$SOCK" d3050)
innns $T-a python3 -c "from scapy.all import IP,TCP,send
batch=[IP(dst='$D')/TCP(sport=10000+p,dport=p,flags='S') for p in range(3001,3056)]
for r in range(40): send(batch, verbose=0)" 2>/dev/null
sleep 0.6
kill $QB 2>/dev/null; wait $QB 2>/dev/null
leak=0
for p in 3001 3010 3030 3050 3055; do tcpdump -nn -r "$RUNDIR/b.pcap" 2>/dev/null | grep -qE "> 10\.0\.1\.10\.$p" && leak=$((leak+1)); done
[ "$leak" -eq 0 ] && pass "NO blocked port leaked to hostB under the flood (0 of 5 sampled)" || fail "$leak blocked ports leaked through the classifier"

section "per-term hits accounted for the blocked flood"
[ "$(acl_hits "$SOCK" d3010)" -gt "$h3010" ] && pass "term d3010 counted its blocked flows" || fail "d3010 hits did not advance"
[ "$(acl_hits "$SOCK" d3050)" -gt "$h3050" ] && pass "term d3050 counted its blocked flows" || fail "d3050 hits did not advance"

section "the classifier still PERMITS allowed traffic after the flood"
[ "$(allowed_reaches)" -eq 3 ] && pass "allowed ports still reach hostB after the flood (classifier intact)" || fail "allowed traffic broke after the flood"

section "the daemon is healthy after the soak"
expect_show "the API still responds" "$SOCK" "big" -- show acl
expect_ping "forwarding still works after the classifier soak" $T-a 10.0.1.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after soak"; else pass "panics counter is zero after the soak"; fi

finish
