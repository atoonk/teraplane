#!/usr/bin/env bash
# 48 — Maglev consistency. A fixed 5-tuple always lands on the SAME backend (sticky),
# flows spread ~evenly across the backend set, and when a backend is removed the balancer
# is CONSISTENT: only flows that were on the removed backend move — the flows on the
# surviving backends keep their backend (a hash reshuffle would move ~everything). We map
# 60 fixed UDP flows to backends by capturing arrivals, then remove one backend via the
# sync API and re-map the same flows.
#
#   client 10.0.9.10 ─ e48c teraplane e48b ─ bridge ─ be1/be2/be3 (lo VIP)
#   VIP 10.0.8.100:9999 udp dsr-l2, 3 backends
source "$(dirname "$0")/../lib/common.sh"
T=e48
SOCK="$RUNDIR/$T.sock"
VIP=10.0.8.100; VPORT=9999

section "Topology (client + three DSR backends)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2; nsadd $T-b3
vlink ${T}c $T-cli eth0
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2 $T-b3; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.8.1$i/24 dev eth0; innns $ns ip route add default via 10.0.8.1
	innns $ns sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null
	innns $ns ip addr add $VIP/32 dev lo
	i=$((i+1))
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
}
routing { table main { } }
loadbalancer {
    vip svc { address $VIP; protocol udp; port $VPORT; mode dsr-l2; backend 10.0.8.11; backend 10.0.8.12; backend 10.0.8.13; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for b in b1 b2 b3; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done

# map: send 60 fixed flows (sport 20000..20059) and record which backend each landed on
# into the global assoc array MAP[sport]=beN.
declare -A MAP
build_map() {
	MAP=()
	local q1 q2 q3 x
	ip netns exec $T-b1 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m1.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q1=$!
	ip netns exec $T-b2 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m2.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q2=$!
	ip netns exec $T-b3 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m3.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q3=$!
	sleep 0.5
	innns $T-cli python3 -c "from scapy.all import IP,UDP,send
for i in range(60): send(IP(dst='$VIP')/UDP(sport=20000+i,dport=$VPORT)/b'x', verbose=0)" 2>/dev/null
	sleep 0.5
	kill $q1 $q2 $q3 2>/dev/null; wait $q1 $q2 $q3 2>/dev/null
	for x in 1 2 3; do
		for sp in $(tcpdump -n -r "$RUNDIR/m$x.pcap" 2>/dev/null | grep -oE "\.200[0-9][0-9] >" | grep -oE "200[0-9][0-9]"); do
			MAP[$sp]="be$x"
		done
	done
}

section "distribution: 60 flows spread across all three backends"
build_map
c1=0; c2=0; c3=0
for sp in "${!MAP[@]}"; do case "${MAP[$sp]}" in be1) c1=$((c1+1));; be2) c2=$((c2+1));; be3) c3=$((c3+1));; esac; done
info "backend shares: be1=$c1 be2=$c2 be3=$c3 (of ${#MAP[@]} mapped)"
[ "$c1" -ge 1 ] && [ "$c2" -ge 1 ] && [ "$c3" -ge 1 ] && pass "all three backends received flows" || fail "uneven ($c1/$c2/$c3)"
[ "${#MAP[@]}" -ge 55 ] && pass "nearly all 60 flows were mapped" || fail "only ${#MAP[@]}/60 flows mapped"
# snapshot round-1 assignment
declare -A R1; for sp in "${!MAP[@]}"; do R1[$sp]="${MAP[$sp]}"; done

section "determinism: a fixed flow lands on the same backend when repeated"
build_map
same=0; tot=0
for sp in "${!R1[@]}"; do tot=$((tot+1)); [ "${MAP[$sp]:-x}" = "${R1[$sp]}" ] && same=$((same+1)); done
info "flows stable across a repeat: $same/$tot"
[ "$tot" -gt 0 ] && [ "$same" -ge $((tot*90/100)) ] && pass "≥90% of flows are sticky to their backend on repeat" || fail "flows not deterministic ($same/$tot)"

section "remove be3 (sync API) — consistency: only be3's flows move, survivors keep their backend"
api "$SOCK" -X PUT -H 'content-type: application/json' -d '{"ttlSeconds":0}' "http://x/v1/lb/agents/qa" >/dev/null 2>&1
api "$SOCK" -X POST -H 'content-type: application/json' \
	-d '{"backends":[{"address":"10.0.8.11","weight":1},{"address":"10.0.8.12","weight":1}]}' \
	"http://x/v1/lb/agents/qa/vips/svc/backends:sync" >/dev/null 2>&1
sleep 0.5
build_map
# be3 must no longer receive any flow
be3_after=0; for sp in "${!MAP[@]}"; do [ "${MAP[$sp]}" = "be3" ] && be3_after=$((be3_after+1)); done
[ "$be3_after" -eq 0 ] && pass "the removed backend be3 receives no traffic" || fail "be3 still got $be3_after flows after removal"
# among flows that were on be1/be2 in round 1, count how many MOVED
survmoved=0; survtot=0
for sp in "${!R1[@]}"; do
	case "${R1[$sp]}" in be1|be2)
		survtot=$((survtot+1)); [ "${MAP[$sp]:-x}" != "${R1[$sp]}" ] && survmoved=$((survmoved+1));;
	esac
done
info "flows previously on be1/be2 that moved after be3 removal: $survmoved/$survtot"
[ "$survtot" -gt 0 ] && [ "$survmoved" -le $((survtot*20/100)) ] && pass "surviving-backend flows stayed put (consistent, ≤20% moved)" || fail "too many survivor flows moved ($survmoved/$survtot) — reshuffle, not consistent"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
