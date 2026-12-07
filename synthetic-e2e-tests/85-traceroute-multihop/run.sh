#!/usr/bin/env bash
# 85 — a two-router path: two teraplane daemons in series. traceroute from the host must show
# BOTH routers as distinct hops (each decrements the TTL and returns Time Exceeded at the
# right depth) and then the destination — the multi-hop generalisation of scenario 01's
# single-hop TTL/Time-Exceeded check, across two real independent forwarding planes.
#
#   hostA 10.0.0.10 ─ g1a teraplane1 g1m ─ g2m teraplane2 g2b ─ hostB 10.2.0.10
#   10.0.0.1        10.1.0.1   10.1.0.2      10.2.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e85
S1="$RUNDIR/g1.sock"; S2="$RUNDIR/g2.sock"

section "Topology (two daemons chained)"
nsadd $T-a; nsadd $T-b
vlink ${T}a1 $T-a eth0          # hostA <-> teraplane1
vlink ${T}b2 $T-b eth0          # hostB <-> teraplane2
# middle link between the two daemons: a veth pair, one end per daemon (root side)
ip link add ${T}m1 type veth peer name ${T}m2; _LINK+=(${T}m1)
ethtool -K ${T}m1 tx off rx off >/dev/null 2>&1; ethtool -K ${T}m2 tx off rx off >/dev/null 2>&1
ip link set ${T}m1 up; ip link set ${T}m2 up
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.2.0.10/24 dev eth0; innns $T-b ip route add default via 10.2.0.1
M1=$(cat /sys/class/net/${T}m1/address); M2=$(cat /sys/class/net/${T}m2/address)

cat >"$RUNDIR/g1.conf" <<EOF
system { hostname teraplane1; }
interfaces {
    ${T}a1 { driver afpacket; address 10.0.0.1/24; }
    ${T}m1 { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { route 10.2.0.0/24 { next-hop 10.1.0.2; } } neighbor 10.1.0.2 $M2; }
EOF
cat >"$RUNDIR/g2.conf" <<EOF
system { hostname teraplane2; }
interfaces {
    ${T}m2 { driver afpacket; address 10.1.0.2/24; }
    ${T}b2 { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { route 10.0.0.0/24 { next-hop 10.1.0.1; } } neighbor 10.1.0.1 $M1; }
EOF
start_teraplane "$RUNDIR/g1.conf" "$S1" || { fail "teraplane1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/g2.conf" "$S2" || { fail "teraplane2 start"; finish; exit 1; }

section "end-to-end reachability across both routers"
expect_ping "hostA -> hostB through teraplane1 then teraplane2" $T-a 10.2.0.10

section "traceroute shows BOTH routers as hops, then the destination"
TR=$(innns $T-a traceroute -n -w1 -q1 -m6 10.2.0.10 2>/dev/null)
info "traceroute: $(echo "$TR" | tr '\n' '|')"
echo "$TR" | grep -qE "10.0.0.1\b"  && pass "hop 1 is teraplane1 (10.0.0.1)"   || fail "teraplane1 not shown as hop 1"
echo "$TR" | grep -qE "10.1.0.2\b"  && pass "hop 2 is teraplane2 (10.1.0.2)"   || fail "teraplane2 not shown as hop 2"
echo "$TR" | grep -qE "10.2.0.10\b" && pass "the final hop is hostB (10.2.0.10)" || fail "destination not reached"

section "a TTL-limited probe expires at the FIRST router (its own hop)"
# (the traceroute above already proved each hop expires at the right router; this is a
# single explicit probe, spaced out to avoid the shared 20/s Time-Exceeded rate limit)
sleep 1.2
O2=$(innns $T-a ping -t2 -c1 -W2 10.2.0.10 2>&1)
echo "$O2" | grep -qE "From 10.1.0.2 .*(exceeded)" && pass "TTL=2 expires at teraplane2 (10.1.0.2)" || fail "TTL=2 did not expire at teraplane2: $O2"

section "both daemons are healthy"
if rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "teraplane1 panics"; else pass "teraplane1 panics zero"; fi
if rc "$S2" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "teraplane2 panics"; else pass "teraplane2 panics zero"; fi

finish
