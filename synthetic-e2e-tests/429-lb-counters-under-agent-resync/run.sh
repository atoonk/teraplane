#!/usr/bin/env bash
# 429 — the load balancer's per-backend counters under a live health agent. A health
# agent re-syncs its backend set on every probe interval, unchanged set included: that
# is how it heart-beats its TTL lease. Each of those syncs re-programs the VIP, and the
# per-backend packet/byte counters live in that program — so `show loadbalancer` read
# zero for a VIP that was demonstrably forwarding at line rate. The forwarding path was
# never wrong; only the observability was, which is the harder failure to notice.
#
# What this pins: counters are CUMULATIVE for the daemon's lifetime across any number
# of idempotent syncs, an unchanged set is a no-op, and a set that really changes still
# takes effect while the surviving backends keep their history.
#
#   client ─ e429c teraplane e429b ─ bridge ─ be1/be2 (dnat: dst rewritten to the backend)
source "$(dirname "$0")/../lib/common.sh"
T=e429
SOCK="$RUNDIR/$T.sock"
VIP=198.51.100.100; VPORT=9000

section "Topology (client + two DNAT backends; the VIP has no config seeds, the agent owns it)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2
vlink ${T}c $T-cli eth0
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.8.1$i/24 dev eth0; innns $ns ip route add default via 10.0.8.1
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
    vip svc { address $VIP; protocol udp; port $VPORT; mode dnat; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for b in b1 b2; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done

BURST=40
blast() { # <sport-base> : BURST distinct UDP flows to the VIP
	innns $T-cli python3 -c "from scapy.all import IP,UDP,send
for i in range($BURST): send(IP(dst='$VIP')/UDP(sport=$1+i,dport=$VPORT)/(b'x'*20), verbose=0)" 2>/dev/null
	sleep 0.3
}
# total packets / bytes across every backend of the VIP, as an operator reads them
lbpkts()  { rc "$SOCK" show loadbalancer 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 ~ /^10\.0\.8\./ {n+=$(NF-1)+0} END{print n+0}'; }
lbbytes() { rc "$SOCK" show loadbalancer 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 ~ /^10\.0\.8\./ {n+=$NF+0} END{print n+0}'; }
# PACKETS/BYTES are the last two columns; WEIGHT prints as "0 (drained)" for a
# drained backend and would otherwise shift a fixed column index by one.
bepkts()  { rc "$SOCK" show loadbalancer 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v a="$1" '$1==a{print $(NF-1)+0}'; }
# the health agent's heartbeat: the SAME backend set, again
resync() { api "$SOCK" -X POST -H 'content-type: application/json' \
	-d '{"backends":[{"address":"10.0.8.11","weight":1},{"address":"10.0.8.12","weight":1}]}' \
	"http://x/v1/lb/agents/hc/vips/svc/backends:sync" >/dev/null 2>&1; sleep 0.2; }

section "an agent registers and syncs its backends"
api "$SOCK" -X PUT -H 'content-type: application/json' -d '{"ttlSeconds":30}' "http://x/v1/lb/agents/hc" >/dev/null 2>&1
resync
expect_show "both agent backends are programmed" "$SOCK" "10.0.8.11" -- show loadbalancer

section "traffic, then the agent's heartbeat re-syncs an identical set"
blast 20000
first=$(lbpkts); firstb=$(lbbytes)
info "after the first burst: $first packets / $firstb bytes"
[ "${first:-0}" -ge 1 ] && pass "the VIP counts the traffic it forwards" || fail "counters are zero after $BURST forwarded packets"
for n in 1 2 3 4 5; do resync; done
after=$(lbpkts); afterb=$(lbbytes)
info "after five identical re-syncs: $after packets / $afterb bytes"
[ "$after" = "$first" ] && pass "five idempotent syncs left the counters untouched" \
	|| fail "an idempotent re-sync moved the counters ($first -> $after): the LB program was rebuilt under them"
[ "$afterb" = "$firstb" ] && pass "byte counters survive the re-sync too" || fail "byte counters changed ($firstb -> $afterb)"

section "counters stay cumulative across syncs (what an operator watches)"
prev=$after
for n in 1 2 3; do
	blast $((30000 + n * 100))
	resync
	now=$(lbpkts)
	if [ "$now" -lt "$prev" ]; then fail "round $n: counters went BACKWARDS ($prev -> $now)"; break; fi
	if [ "$now" -le "$prev" ]; then fail "round $n: counters did not advance for $BURST packets ($prev -> $now)"; break; fi
	info "round $n: $prev -> $now"
	prev=$now
	[ "$n" = 3 ] && pass "counters are monotonic and cumulative under a heart-beating agent"
done

section "a set that really changes still takes effect, and history survives it"
was11=$(bepkts 10.0.8.11)
api "$SOCK" -X POST -H 'content-type: application/json' \
	-d '{"backends":[{"address":"10.0.8.11","weight":0},{"address":"10.0.8.12","weight":1}]}' \
	"http://x/v1/lb/agents/hc/vips/svc/backends:sync" >/dev/null 2>&1
sleep 0.3
expect_show "draining a backend reaches the datapath" "$SOCK" "10.0.8.11 +0 \(drained\)" -- show loadbalancer
now11=$(bepkts 10.0.8.11)
if [ "${was11:-0}" -eq 0 ]; then
	fail "the backend being drained had no history to keep (nothing was asserted)"
elif [ "${now11:-0}" = "${was11:-0}" ]; then
	pass "the drained backend keeps its forwarding history ($now11)"
else
	fail "drain reset the backend's counters ($was11 -> $now11)"
fi
before12=$(bepkts 10.0.8.12)
blast 40000
after12=$(bepkts 10.0.8.12)
[ "${after12:-0}" -gt "${before12:-0}" ] && pass "new flows land on the one live backend ($before12 -> $after12)" \
	|| fail "the live backend took no new traffic after the drain ($before12 -> $after12)"
[ "$(bepkts 10.0.8.11)" = "${was11:-0}" ] && pass "the drained backend takes no new flows" \
	|| fail "the drained backend still served new flows"

section "the agent's lease is unaffected by any of this"
expect_show "show loadbalancer agents still lists the agent" "$SOCK" "hc" -- show loadbalancer agents
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
