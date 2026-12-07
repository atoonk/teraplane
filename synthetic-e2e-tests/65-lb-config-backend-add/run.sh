#!/usr/bin/env bash
# 65 — managing LB backends through the CONFIG plane (set/commit), not the health-agent
# API. The edit is live (no port restart), so the balancer's flow pinning holds across it:
# adding a backend brings it into rotation for NEW flows (about 1/N of them) while every
# flow already seen stays on its backend; removing it moves the flows pinned to it back to
# the seeds. Until the edit became live this lab saw a third of the SEEN flows move, which
# was the restart emptying the flow cache.
#
#   client ─ e65c teraplane e65b ─ bridge ─ be1/be2/be3 (lo VIP) ; seeds be1,be2 ; add/remove be3
source "$(dirname "$0")/../lib/common.sh"
T=e65
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
VIP=10.0.8.100; VPORT=9999

section "Topology (client + three DSR backends; config seeds be1/be2)"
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
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
for b in b1 b2 b3; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done

declare -A MAP
build_map() { # <sport-base>
	MAP=(); local q1 q2 q3 x sp
	ip netns exec $T-b1 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m1.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q1=$!
	ip netns exec $T-b2 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m2.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q2=$!
	ip netns exec $T-b3 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/m3.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q3=$!
	sleep 0.5
	innns $T-cli python3 -c "from scapy.all import IP,UDP,send
for i in range(60): send(IP(dst='$VIP')/UDP(sport=$1+i,dport=$VPORT)/b'x', verbose=0)" 2>/dev/null
	sleep 0.5
	kill $q1 $q2 $q3 2>/dev/null; wait $q1 $q2 $q3 2>/dev/null
	for x in 1 2 3; do for sp in $(tcpdump -n -r "$RUNDIR/m$x.pcap" 2>/dev/null | grep -oE "\.[0-9]{5} >" | grep -oE "[0-9]{5}"); do MAP[$sp]="be$x"; done; done
}

section "baseline: seeds be1/be2 serve, be3 idle"
build_map 20000
c3=0; for sp in "${!MAP[@]}"; do [ "${MAP[$sp]}" = be3 ] && c3=$((c3+1)); done
[ "$c3" -eq 0 ] && pass "be3 receives nothing before it is added" || fail "be3 got traffic pre-add ($c3)"
declare -A R1; for sp in "${!MAP[@]}"; do R1[$sp]="${MAP[$sp]}"; done

section "ADD be3 via the config plane (set + commit): new flows reach it, seen flows stay"
expect_ok "set the new backend" rc "$SOCK" set loadbalancer vip svc backend 10.0.8.13
PLAN=$(rc "$SOCK" show diff 2>&1)
if grep -q "port restart" <<<"$PLAN"; then fail "the backend add is planned as a port restart: $PLAN"; else pass "the backend add is planned as a live change"; fi
expect_ok "commit the backend add" rc "$SOCK" commit -comment add-be3-65
sleep 0.4
build_map 20000    # the SAME flows: pinned, none may move
c3=0; moved=0; surv=0
for sp in "${!R1[@]}"; do
	[ -n "${MAP[$sp]:-}" ] || continue   # a flow the capture missed says nothing
	[ "${MAP[$sp]}" = be3 ] && c3=$((c3+1))
	surv=$((surv+1)); [ "${MAP[$sp]}" != "${R1[$sp]}" ] && moved=$((moved+1))
done
info "after add: $moved of $surv seen flows moved, $c3 of them to be3"
[ "$surv" -ge 50 ] && [ "$moved" -eq 0 ] && pass "every seen flow stayed on its backend ($surv compared)" || fail "seen flows moved on a live add ($moved/$surv; a restart empties the pins)"
build_map 21000    # NEW flows: the new backend takes its share
n3=0; for sp in "${!MAP[@]}"; do [ "${MAP[$sp]}" = be3 ] && n3=$((n3+1)); done
info "new flows: be3 serves $n3 of ${#MAP[@]}"
[ "${#MAP[@]}" -ge 50 ] && [ "$n3" -ge 5 ] && [ "$n3" -le 40 ] && pass "be3 serves about a third of the new flows ($n3/${#MAP[@]})" || fail "be3 serves $n3 of ${#MAP[@]} new flows after the add"
expect_show "show loadbalancer lists be3 with traffic" "$SOCK" "10.0.8.13" -- show loadbalancer

section "REMOVE be3 via the config plane (delete + commit): back to the seeds"
expect_ok "delete the backend" rc "$SOCK" delete loadbalancer vip svc backend 10.0.8.13
expect_ok "commit the removal" rc "$SOCK" commit -comment del-be3-65
sleep 0.4
build_map 21000    # the flows that were pinned to be3 must leave it
c3=0; for sp in "${!MAP[@]}"; do [ "${MAP[$sp]}" = be3 ] && c3=$((c3+1)); done
[ "${#MAP[@]}" -ge 50 ] && [ "$c3" -eq 0 ] && pass "the flows pinned to be3 moved to the seeds (${#MAP[@]} mapped)" || fail "be3 still served $c3 pinned flows after removal (${#MAP[@]} mapped)"
build_map 30000
c3=0; for sp in "${!MAP[@]}"; do [ "${MAP[$sp]}" = be3 ] && c3=$((c3+1)); done
[ "$c3" -eq 0 ] && pass "be3 receives nothing again after removal" || fail "be3 still served after removal ($c3)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
