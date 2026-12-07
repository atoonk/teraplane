#!/usr/bin/env bash
# 60 — the load balancer's health-agent lifecycle (the sync API + TTL lease). A VIP's
# backends start from the committed config seeds; a registered agent can declaratively
# ADD a backend and DRAIN a seed (weight 0), and its contributions merge over the seeds.
# Crucially, the lease is soft state: if the agent stops heart-beating, everything it
# pushed is withdrawn within the TTL and the VIP reverts to its static seeds. This is
# what keeps a crashed health-checker from permanently reshaping traffic.
#
#   client ─ e60c teraplane e60b ─ bridge ─ be1/be2/be3 (lo VIP)
#   config seeds: be1, be2 ; agent: drain be2 (w0) + add be3 (w1) ; TTL 2s
source "$(dirname "$0")/../lib/common.sh"
T=e60
SOCK="$RUNDIR/$T.sock"
VIP=10.0.8.100; VPORT=9999

section "Topology (client + three DSR backends; config seeds only be1/be2)"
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
    vip svc { address $VIP; protocol udp; port $VPORT; mode dsr-l2; backend 10.0.8.11; backend 10.0.8.12; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for b in b1 b2 b3; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done

# send 60 UDP flows from a fresh sport base and report per-backend counts into B1/B2/B3.
B1=0; B2=0; B3=0
measure() { # <sport-base>
	local base="$1"
	ip netns exec $T-b1 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m1.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & local q1=$!
	ip netns exec $T-b2 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m2.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & local q2=$!
	ip netns exec $T-b3 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m3.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & local q3=$!
	sleep 0.5
	innns $T-cli python3 -c "from scapy.all import IP,UDP,send
for i in range(60): send(IP(dst='$VIP')/UDP(sport=$base+i,dport=$VPORT)/b'x', verbose=0)" 2>/dev/null
	sleep 0.5
	kill $q1 $q2 $q3 2>/dev/null; wait $q1 $q2 $q3 2>/dev/null
	B1=$(tcpdump -n -r "$RUNDIR/m1.pcap" 2>/dev/null | grep -c "$VIP.$VPORT")
	B2=$(tcpdump -n -r "$RUNDIR/m2.pcap" 2>/dev/null | grep -c "$VIP.$VPORT")
	B3=$(tcpdump -n -r "$RUNDIR/m3.pcap" 2>/dev/null | grep -c "$VIP.$VPORT")
}

section "with only config seeds, traffic uses be1/be2 (never the unseeded be3)"
measure 20000
info "seeds only: be1=$B1 be2=$B2 be3=$B3"
[ "${B1:-0}" -ge 1 ] && [ "${B2:-0}" -ge 1 ] && pass "both seeded backends serve" || fail "seed distribution off ($B1/$B2/$B3)"
[ "${B3:-0}" -eq 0 ] && pass "the unseeded be3 gets no traffic" || fail "be3 got traffic without being seeded ($B3)"

section "an agent DRAINS be2 (weight 0) and ADDS be3 — its set merges over the seeds"
api "$SOCK" -X PUT  -H 'content-type: application/json' -d '{"ttlSeconds":2}' "http://x/v1/lb/agents/hc" >/dev/null 2>&1
api "$SOCK" -X POST -H 'content-type: application/json' \
	-d '{"backends":[{"address":"10.0.8.11","weight":1},{"address":"10.0.8.12","weight":0},{"address":"10.0.8.13","weight":1}]}' \
	"http://x/v1/lb/agents/hc/vips/svc/backends:sync" >/dev/null 2>&1
sleep 0.4
# Asked for now, not after the measurement: the lease is 2 s, and a measurement
# that takes longer than that on a busy box finds the agent already gone.
expect_show "show loadbalancer agents lists the agent" "$SOCK" "hc" -- show loadbalancer agents
measure 30000
info "under agent: be1=$B1 be2(drained)=$B2 be3(added)=$B3"
[ "${B3:-0}" -ge 1 ] && pass "the agent-added be3 now serves traffic" || fail "be3 not brought into rotation ($B3)"
[ "${B2:-0}" -eq 0 ] && pass "the drained be2 (weight 0) gets no NEW flows" || fail "drained be2 still took new flows ($B2)"

section "let the TTL lease expire — the VIP reverts to its config seeds"
sleep 3   # TTL is 2s and we stop heart-beating; the lease expires
measure 40000
info "after lease expiry: be1=$B1 be2=$B2 be3=$B3"
[ "${B3:-0}" -eq 0 ] && pass "be3 (agent-only) is withdrawn once the lease expires" || fail "be3 still served after expiry ($B3)"
[ "${B2:-0}" -ge 1 ] && pass "be2 is back in rotation (reverted to the static seeds)" || fail "be2 did not recover after expiry ($B2)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
