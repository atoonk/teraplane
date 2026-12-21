#!/usr/bin/env bash
# 567 - A bond's routes follow its bundle, not one member's link.
#
#   [client 10.9.0.2] -- e567c
#   Teraplane bond0 +-- e567m0 ==== m0 --+ kernel sb (static, balance-xor) 10.0.9.2
#   10.0.9.1        +-- e567m1 ==== m1 --+   sb.100 10.0.19.2
#     .100 10.0.19.1
#   Teraplane bond1 +-- e567n0 ==== n0 --+ kernel lb (802.3ad, fast) 10.0.10.2
#   10.0.10.1       +-- e567n1 ==== n1 --+
#             e567b 10.0.1.1 ------------- bk 10.0.1.2 (the backup)
#
#   203.0.113.0/24  { next-hop 10.0.9.2;  next-hop 10.0.1.2 distance 30; }  through bond0, else b
#   198.51.100.0/24 { next-hop 10.0.10.2; next-hop 10.0.1.2 distance 30; }  through bond1, else b
#
# With no commit:
#   - one member of bond0 losing its carrier changes nothing: the bundle
#     still has a member, and the routes stay where they are throughout;
#   - both members down take bond0's subnet, its VLAN unit's subnet, and the
#     static through it out of the table at once, and the floating backup
#     carries the traffic;
#   - one member back returns them after the up hold (a second), not before;
#   - bond1's partner going silent (its LACPDUs dropped, every carrier up)
#     withdraws bond1's subnet and the static through it; the partner
#     speaking again returns them.
# Answers from the partner leave by bk whatever way a ping came in: what is
# counted is the ICMP that arrives on bk.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e567
SOCK="$RUNDIR/$T.sock"
kbond_need
BOUND_S=${BOUND_S:-3}
P4=203.0.113.0/24 L4=198.51.100.0/24

section "Topology"
nsadd $T-c; nsadd $T-s
vlink ${T}c $T-c eth0
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
for m in m0 m1 n0 n1; do mlink ${T}$m $T-s $m; done
kbond_static $T-s sb 10.0.9.2/24 m0 m1
ip -n $T-s link add link sb name sb.100 type vlan id 100
ip -n $T-s link set sb.100 up
ip -n $T-s addr add 10.0.19.2/24 dev sb.100
kbond $T-s lb 10.0.10.2/24 "lacp_rate fast" n0 n1
vlink ${T}b $T-s bk
innns $T-s ip addr add 10.0.1.2/24 dev bk
innns $T-s ip addr add 203.0.113.1/32 dev lo
innns $T-s ip addr add 198.51.100.1/32 dev lo
innns $T-s ip route add 10.9.0.0/24 via 10.0.1.1
innns $T-s tc qdisc add dev bk ingress
innns $T-s tc filter add dev bk ingress protocol ip u32 match ip protocol 1 0xff action ok
cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}c  { driver afpacket; address 10.9.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; vlan 100 { address 10.0.19.1/24; } }
    ${T}n0 { driver afpacket; }
    ${T}n1 { driver afpacket; }
    bond1  { bond { member ${T}n0; member ${T}n1; lacp active; } address 10.0.10.1/24; }
    ${T}b  { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main {
        route $P4 { next-hop 10.0.9.2; next-hop 10.0.1.2 distance 30; }
        route $L4 { next-hop 10.0.10.2; next-hop 10.0.1.2 distance 30; }
    }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# routes: the FIB as `show routes` prints it; "absent" is never read off a failed query.
routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes >/dev/null && [ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
icmp_on_b() { innns $T-s tc -s filter show dev bk ingress | awk '/Sent/ { print $4; exit }' | grep . || echo 0; }
# reach <dst> <bond|backup> <what>: the client's pings to dst are answered,
# and they arrived by the backup bk, or not by it
reach() {
	local dst=$1 by=$2 what=$3 b0 n ok=0 i
	b0=$(icmp_on_b)
	for i in 1 2 3 4 5; do innns $T-c ping -c1 -W1 "$dst" >/dev/null 2>&1 && ok=$((ok + 1)); done
	n=$(($(icmp_on_b) - b0))
	[ "$ok" -ge 4 ] && pass "$what: $ok of 5 pings to $dst answered" || fail "$what: $ok of 5 pings to $dst answered"
	case $by in
	bond) [ "$n" -eq 0 ] && pass "$what: none came in by the backup" || fail "$what: $n came in by the backup, want none" ;;
	backup) [ "$n" -ge "$ok" ] && [ "$n" -gt 0 ] && pass "$what: all came in by the backup ($n)" || fail "$what: $n came in by the backup, want $ok" ;;
	esac
}
bond0_in() {
	fib_via $P4 10.0.9.2 && fib_has 10.0.9.0/24 && fib_has 10.0.19.0/24
}
bond0_out() {
	fib_via $P4 10.0.1.2 && fib_lacks 10.0.9.0/24 && fib_lacks 10.0.19.0/24
}
bond1_in() { fib_via $L4 10.0.10.2 && fib_has 10.0.10.0/24; }
bond1_out() { fib_via $L4 10.0.1.2 && fib_lacks 10.0.10.0/24; }
carrier() { [ "$(cat /sys/class/net/$1/carrier 2>/dev/null)" = 1 ]; }

section "both bonds up"
expect_eventually "bond0: its subnet, its VLAN unit's, and $P4 through it" $BOUND_S bond0_in
reach 203.0.113.1 bond "bond0 up"
expect_eventually "bond1 (LACP): the partner agreed, its subnet and $L4 through it" 20 bond1_in
reach 198.51.100.1 bond "bond1 up"

section "one member of bond0 loses its carrier: nothing moves"
ip -n $T-s link set m0 down
expect_eventually "${T}m0 has no carrier" $BOUND_S eval '! carrier ${T}m0'
stayed=1
for _ in $(seq 1 20); do bond0_in || { stayed=0; break; }; sleep 0.1; done
[ $stayed = 1 ] && pass "bond0's routes stayed throughout two seconds on one member" || fail "bond0's routes moved with one member of two still up"
reach 203.0.113.1 bond "one member down"

section "the last member of bond0 loses its carrier: withdrawn, the backup takes over"
ip -n $T-s link set m1 down
expect_eventually "bond0's subnet, its VLAN unit's subnet and $P4 through it left; $P4 is through the backup" $BOUND_S bond0_out
reach 203.0.113.1 backup "both members down"

section "one member back: the routes return after the up hold"
t0=$(date +%s%N)
ip -n $T-s link set m1 up
if wait_for $BOUND_S bond0_in; then
	ms=$((($(date +%s%N) - t0) / 1000000))
	[ "$ms" -ge 900 ] && pass "bond0 back after ${ms}ms: after the one-second hold" || fail "bond0 back after ${ms}ms: before the hold ran out"
else
	fail "bond0 did not come back within ${BOUND_S}s"
fi
reach 203.0.113.1 bond "one member back"
ip -n $T-s link set m0 up

section "bond1's partner stops speaking LACP, carriers up: withdrawn"
for m in n0 n1; do
	innns $T-s tc qdisc add dev $m clsact
	innns $T-s tc filter add dev $m egress protocol 0x8809 matchall action drop
done
expect_eventually "bond1's subnet and $L4 through it left; $L4 is through the backup" 8 bond1_out
carrier ${T}n0 && carrier ${T}n1 && pass "both of bond1's carriers stayed up" || fail "a carrier of bond1 dropped: the lab did not test what it claims"
bond0_in && pass "bond0 is untouched" || fail "bond0 moved too"
reach 198.51.100.1 backup "partner silent"

section "bond1's partner speaks again: back"
for m in n0 n1; do innns $T-s tc qdisc del dev $m clsact; done
expect_eventually "bond1's subnet and $L4 through it are back" 20 bond1_in
reach 198.51.100.1 bond "partner back"

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
