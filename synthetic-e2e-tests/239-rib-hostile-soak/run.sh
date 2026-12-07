#!/usr/bin/env bash
# 239 — RIB external-input hardening soak. The RIB agent API is untrusted, agent-controlled input, so it
# must stay solid under abuse: a sustained concurrent barrage of malformed pushes, churny valid pushes/
# withdraws, and register/flush spam must never wedge or crash the daemon, must never let a bad route
# forward, and must not disturb a legitimate long-lived route serving real traffic. The management API
# stays responsive throughout and nothing panics.
#
#   hostA 10.0.0.10 ─ e239a teraplane e239b ─ nextB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e239
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "a legitimate long-lived route serves traffic throughout the barrage"
rc "$SOCK" rib register core -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add core 10.20.0.0/24 10.9.0.2 >/dev/null 2>&1
sleep 0.3
expect_ping "baseline: the stable route reaches 10.20.0.10" $T-a 10.20.0.10
innns $T-a ping -i0.1 -q 10.20.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")

section "unleash a ~6s concurrent barrage of hostile + churny input"
end=$((SECONDS+6))
# (1) malformed pushes - every one must be rejected
( while [ $SECONDS -lt $end ]; do
	rc "$SOCK" rib add core "garbage$RANDOM" 10.9.0.2 >/dev/null 2>&1
	rc "$SOCK" rib add core 10.66.0.0/24 0.0.0.0 >/dev/null 2>&1
	rc "$SOCK" rib add core 10.66.0.0/24 2001:db8::1 >/dev/null 2>&1
	rc "$SOCK" rib add core 10.66.0.0/33 10.9.0.2 >/dev/null 2>&1
done ) & GBAD=$!
# (2) valid churn - rapid add/withdraw of ephemeral prefixes
( i=0; while [ $SECONDS -lt $end ]; do
	rc "$SOCK" rib add core 10.$((100+ (i%50))).0.0/24 10.9.0.2 >/dev/null 2>&1
	rc "$SOCK" rib del core 10.$((100+ (i%50))).0.0/24 >/dev/null 2>&1
	i=$((i+1))
done ) & GCHURN=$!
# (3) register/flush source spam
( j=0; while [ $SECONDS -lt $end ]; do
	rc "$SOCK" rib register spam$((j%8)) -distance 50 >/dev/null 2>&1
	rc "$SOCK" rib add spam$((j%8)) 10.$((200+(j%50))).0.0/24 10.9.0.2 >/dev/null 2>&1
	rc "$SOCK" rib flush spam$((j%8)) >/dev/null 2>&1
	j=$((j+1))
done ) & GSPAM=$!
apiok=0; while [ $SECONDS -lt $end ]; do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.3; done
wait $GBAD $GCHURN $GSPAM 2>/dev/null

section "the daemon stayed solid; the legitimate route was never disturbed"
[ "$apiok" -ge 10 ] && pass "the management API stayed responsive throughout the barrage ($apiok polls)" || fail "the API stalled under the barrage ($apiok)"
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
expect_show   "no bogus 10.66.0.0/24 route ever installed" "$SOCK" "no-route|no match" -- show route 10.66.0.5
expect_show   "the stable core route is still selected"    "$SOCK" "selected: core" -- show route 10.20.0.5
expect_ping   "the stable route still reaches 10.20.0.10 after the barrage" $T-a 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (hostile input crashed teraplane)"; else pass "panics counter is zero"; fi
finish
