#!/usr/bin/env bash
# 216 — IPv6 load-balancer VIP (DSR-L2). A v6 VIP spreads flows across a set of v6 backends on one L2
# segment and pins each flow consistently (Maglev). This drives many distinct UDP flows at a v6 VIP and
# confirms all three backends receive traffic, and that a fixed 5-tuple always lands on the same backend.
#
#   client 2001:db8:8::10 ─ e216c teraplane e216b ══(bridge)══ backends 2001:db8:8::{11,12,13}   VIP ...::100
source "$(dirname "$0")/../lib/common.sh"
T=e216
SOCK="$RUNDIR/$T.sock"
VIP=2001:db8:8::100; VPORT=9999

section "Topology (v6 client + three v6 DSR backends on one bridged L2 segment)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2; nsadd $T-b3
vlink ${T}c $T-cli eth0
innns $T-cli ip -6 addr add 2001:db8:8::10/64 dev eth0; innns $T-cli ip -6 route add default via 2001:db8:8::1
# a Linux bridge ties the three backends into one L2 segment behind a single teraplane port
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2 $T-b3; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip -6 addr add 2001:db8:8::1$i/64 dev eth0; innns $ns ip -6 route add default via 2001:db8:8::1
	innns $ns ip -6 addr add $VIP/128 dev lo 2>/dev/null   # own the VIP so DSR traffic is accepted
	i=$((i+1))
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}c { driver afpacket; address 2001:db8:8::1/64; }
    ${T}b { driver afpacket; address 2001:db8:8::2/64; }
}
loadbalancer {
    vip svc6 { address $VIP; protocol udp; port $VPORT; mode dsr-l2; backend 2001:db8:8::11; backend 2001:db8:8::12; backend 2001:db8:8::13; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# robustly resolve teraplane's ND for every backend (the DSR L2 rewrite needs each backend's MAC)
for b in b1 b2 b3; do for i in 1 2 3 4 5; do innns $T-$b ping6 -c1 -W1 2001:db8:8::2 >/dev/null 2>&1 && break; sleep 0.2; done; done
innns $T-cli ping6 -c1 -W1 2001:db8:8::1 >/dev/null 2>&1
expect_show "the v6 VIP is installed" "$SOCK" "$VIP|svc6" -- show loadbalancer
CMAC=$(cat /sys/class/net/${T}c/address)
# measure at the load balancer's own per-backend packet counters (ground truth for the balancing
# decision) rather than backend-side captures, which depend on bridge/ND delivery timing in the harness
bpkts() { rc "$SOCK" show loadbalancer 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v a="$1" '$1==a{print $3+0}'; }
# a warm-up VIP burst forces any lazy backend-ND resolution to complete before we measure (the first
# packet to an unresolved backend is dropped arp-pending while the NS/NA round-trip happens)
innns $T-cli python3 -c "from scapy.all import *; sendp([Ether(dst='$CMAC')/IPv6(src='2001:db8:8::10',dst='$VIP')/UDP(sport=100+i,dport=$VPORT)/Raw(b'w') for i in range(30)], iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
sleep 1.2

section "many distinct flows spread across all three v6 backends"
a0=$(bpkts 2001:db8:8::11); b0=$(bpkts 2001:db8:8::12); c0=$(bpkts 2001:db8:8::13)
innns $T-cli python3 -c "
from scapy.all import *
pkts=[Ether(dst='$CMAC')/IPv6(src='2001:db8:8::10',dst='$VIP')/UDP(sport=20000+i,dport=$VPORT)/Raw(b'x') for i in range(90)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)
" 2>/dev/null
sleep 0.6
n1=$(( $(bpkts 2001:db8:8::11) - a0 )); n2=$(( $(bpkts 2001:db8:8::12) - b0 )); n3=$(( $(bpkts 2001:db8:8::13) - c0 ))
info "backend distribution (LB counters): b1=$n1 b2=$n2 b3=$n3"
[ "$n1" -ge 1 ] && [ "$n2" -ge 1 ] && [ "$n3" -ge 1 ] && pass "all three v6 backends received traffic (spread)" || fail "distribution skipped a backend (b1=$n1 b2=$n2 b3=$n3)"
[ $((n1+n2+n3)) -ge 80 ] && pass "the flows were balanced across the backends ($((n1+n2+n3))/90)" || fail "too few flows balanced ($((n1+n2+n3)))"

section "a fixed flow is sticky (always the same backend)"
a0=$(bpkts 2001:db8:8::11); b0=$(bpkts 2001:db8:8::12); c0=$(bpkts 2001:db8:8::13)
innns $T-cli python3 -c "from scapy.all import *; sendp([Ether(dst='$CMAC')/IPv6(src='2001:db8:8::10',dst='$VIP')/UDP(sport=33333,dport=$VPORT)/Raw(b'y')]*15, iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
sleep 0.6
s1=$(( $(bpkts 2001:db8:8::11) - a0 )); s2=$(( $(bpkts 2001:db8:8::12) - b0 )); s3=$(( $(bpkts 2001:db8:8::13) - c0 ))
hits=0; for v in $s1 $s2 $s3; do [ "$v" -ge 1 ] && hits=$((hits+1)); done
info "the fixed flow landed on: b1=$s1 b2=$s2 b3=$s3"
[ "$hits" -eq 1 ] && pass "the fixed flow is pinned to exactly one backend (sticky)" || fail "the fixed flow hit $hits backends (not sticky)"

# The health-agent API on a v6 VIP. The sync used to refuse every address that was not IPv4, so a
# v6 VIP could only ever use the backends in its config (ledger L-S2).
burst() { # <sport-base> : 90 new flows, per-backend deltas into D1 D2 D3
	local a0 b0 c0
	a0=$(bpkts 2001:db8:8::11); b0=$(bpkts 2001:db8:8::12); c0=$(bpkts 2001:db8:8::13)
	innns $T-cli python3 -c "
from scapy.all import *
sendp([Ether(dst='$CMAC')/IPv6(src='2001:db8:8::10',dst='$VIP')/UDP(sport=$1+i,dport=$VPORT)/Raw(b'z') for i in range(90)], iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
	sleep 0.6
	D1=$(( $(bpkts 2001:db8:8::11) - ${a0:-0} )); D2=$(( $(bpkts 2001:db8:8::12) - ${b0:-0} )); D3=$(( $(bpkts 2001:db8:8::13) - ${c0:-0} ))
}
sync6() { # <json body> : HTTP status into CODE, body into BODY
	BODY=$(api "$SOCK" -X POST -H 'content-type: application/json' -d "$1" -w '\n%{http_code}' "http://x/v1/lb/agents/hc6/vips/svc6/backends:sync")
	CODE=${BODY##*$'\n'}; BODY=${BODY%$'\n'*}
}

section "an agent takes the v6 VIP over: ::12 drained, ::11 and ::13 serve"
api "$SOCK" -X PUT -H 'content-type: application/json' -d '{"ttlSeconds":5}' "http://x/v1/lb/agents/hc6" >/dev/null 2>&1
sync6 '{"backends":[{"address":"2001:db8:8::11","weight":1},{"address":"2001:db8:8::12","weight":0},{"address":"2001:db8:8::13","weight":1}]}'
[ "$CODE" = 200 ] && pass "the sync of v6 backends is accepted (200)" || fail "sync refused: $CODE $BODY"
sleep 0.4
burst 40000
info "under the agent: b1=$D1 b2(drained)=$D2 b3=$D3"
[ "$D2" -eq 0 ] && pass "the drained ::12 takes no new flows" || fail "drained ::12 took $D2 new flows"
[ "$D1" -ge 1 ] && [ "$D3" -ge 1 ] && [ $((D1+D3)) -ge 80 ] && pass "::11 and ::13 carry the flows ($((D1+D3))/90)" || fail "b1=$D1 b3=$D3"

section "a backend of the other family is refused and changes nothing"
sync6 '{"backends":[{"address":"2001:db8:8::12","weight":1},{"address":"10.0.8.11","weight":1}]}'
[ "$CODE" = 400 ] && pass "an IPv4 backend on a v6 VIP is refused (400)" || fail "want 400, got $CODE $BODY"
printf '%s' "$BODY" | grep -q 'is IPv4 and vip .*svc6.* is IPv6' && pass "the refusal names the backend and the VIP" || fail "message: $BODY"
burst 50000
[ "$D2" -eq 0 ] && [ $((D1+D3)) -ge 80 ] && pass "the set from before the refused sync still stands (b1=$D1 b2=$D2 b3=$D3)" || fail "refused sync changed the set (b1=$D1 b2=$D2 b3=$D3)"

section "the lease expires: the VIP is back on its three config backends"
sleep 6   # TTL 5 s and no heartbeat since the accepted sync (a refused one does not renew the lease)
burst 60000
info "after expiry: b1=$D1 b2=$D2 b3=$D3"
[ "$D1" -ge 1 ] && [ "$D2" -ge 1 ] && [ "$D3" -ge 1 ] && pass "all three config backends serve again" || fail "b1=$D1 b2=$D2 b3=$D3"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
