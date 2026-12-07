#!/usr/bin/env bash
# 99 — RIB best-path failover with real forwarding. Two route sources advertise the same
# prefix via different next-hops at different admin distances; the lower-distance path wins
# and carries traffic. Withdraw it and the backup takes over automatically (traffic keeps
# flowing, now via the other egress); restore it and the primary is preferred again.
# Scenario 30 checked distance shadowing in the RIB; this proves the DATAPLANE follows it.
#
#   hostA ─ e99a teraplane ┬ e99p ─ primary 10.1.0.2  (both own 10.20.0.10)
#                      └ e99b ─ backup  10.2.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e99
SOCK="$RUNDIR/$T.sock"

section "Topology (two egress paths to the same destination)"
nsadd $T-a; nsadd $T-p; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}p $T-p eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-p ip addr add 10.1.0.2/24 dev eth0; innns $T-p ip route add default via 10.1.0.1; innns $T-p ip addr add 10.20.0.10/32 dev eth0
innns $T-b ip addr add 10.2.0.2/24 dev eth0; innns $T-b ip route add default via 10.2.0.1; innns $T-b ip addr add 10.20.0.10/32 dev eth0
PMAC=$(innns $T-p cat /sys/class/net/eth0/address); BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}p { driver afpacket; address 10.1.0.1/24; }
    ${T}b { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } neighbor 10.1.0.2 $PMAC; neighbor 10.2.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" rib register primary -distance 10 >/dev/null 2>&1
rc "$SOCK" rib register backup  -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add primary 10.20.0.0/24 10.1.0.2 >/dev/null 2>&1
rc "$SOCK" rib add backup  10.20.0.0/24 10.2.0.2 >/dev/null 2>&1
sleep 0.3

# which egress does traffic to 10.20.0.10 take? -> "p" or "b" (by capture)
egress() {
	ip netns exec $T-p tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/p.pcap" icmp >/dev/null 2>&1 & local qp=$!
	ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/b.pcap" icmp >/dev/null 2>&1 & local qb=$!
	sleep 0.4; innns $T-a ping -c3 -i0.2 -W1 10.20.0.10 >/dev/null 2>&1; sleep 0.3
	kill $qp $qb 2>/dev/null; wait $qp $qb 2>/dev/null
	local np=$(tcpdump -n -r "$RUNDIR/p.pcap" 2>/dev/null | grep -c "10.20.0.10")
	local nb=$(tcpdump -n -r "$RUNDIR/b.pcap" 2>/dev/null | grep -c "10.20.0.10")
	if [ "${np:-0}" -gt "${nb:-0}" ]; then echo "p"; elif [ "${nb:-0}" -gt 0 ]; then echo "b"; else echo "none"; fi
}

section "the lower-distance (primary) path is used"
expect_ping "hostA reaches 10.20.0.10" $T-a 10.20.0.10
expect_show "the RIB prefers the primary next-hop 10.1.0.2" "$SOCK" "10.1.0.2" -- show route 10.20.0.10
e=$(egress); info "egress path: $e"
[ "$e" = p ] && pass "traffic egresses the PRIMARY path (via 10.1.0.2)" || fail "not using the primary ($e)"

section "withdraw the primary route — the backup takes over automatically"
rc "$SOCK" rib del primary 10.20.0.0/24 >/dev/null 2>&1; sleep 0.4
expect_ping "hostA still reaches 10.20.0.10 (failed over)" $T-a 10.20.0.10
expect_show "the RIB now uses the backup next-hop 10.2.0.2" "$SOCK" "10.2.0.2" -- show route 10.20.0.10
e=$(egress); info "egress path after failover: $e"
[ "$e" = b ] && pass "traffic egresses the BACKUP path (via 10.2.0.2) after failover" || fail "did not fail over to backup ($e)"

section "restore the primary — it is preferred again"
rc "$SOCK" rib add primary 10.20.0.0/24 10.1.0.2 >/dev/null 2>&1; sleep 0.4
expect_show "the RIB prefers the primary again" "$SOCK" "10.1.0.2" -- show route 10.20.0.10
e=$(egress); info "egress path after restore: $e"
[ "$e" = p ] && pass "traffic reverts to the PRIMARY path" || fail "did not revert to primary ($e)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
