#!/usr/bin/env bash
# 260 — min-links, verified on the wire. bond0 has min-links 2 over two members, so it stays up ONLY while
# at least two members are up. With both up it forwards; bring ONE member down and the WHOLE bond goes down
# (unreachable) even though the other member is still up - that is the min-links contract, and the opposite
# of the default (min-links 1, scenario 253, where one surviving member keeps forwarding). Bringing the
# member back up restores the bond. Pure carrier detection: no config change.
#
#   gen 10.0.0.10 ─ e260i teraplane (bond0 10.0.9.1, min-links 2) ┬ e260m0 ┐ (bridge) ─ host 10.0.9.10
#                                                             └ e260m1 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e260
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond0 with min-links 2 over two members)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0
ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; min-links 2; } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
upcount() { rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$3 ~ /'"$T"'m/ && $10=="yes"' | wc -l; }
# LINK is the member's own carrier, whatever the bond does with it.
linkcol() { rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v m="$1" '$3 == m { print $5 }'; }

section "both members up: the bond is up (min-links 2 satisfied)"
expect_ping "with two members up, gen reaches the host through the bond" $T-g 10.0.9.10
[ "$(upcount)" -eq 2 ] && pass "show bond reports both members up" || fail "expected 2 members up, got $(upcount)"

section "one member down: below min-links 2, the WHOLE bond goes down (even though one is up)"
ip link set ${T}m0 down
sleep 1.0   # let the 250ms link monitor poll and reprogram
# m1's OS carrier is still up (it is NOT m1 that failed) ...
[ "$(cat /sys/class/net/${T}m1/operstate)" = up ] && pass "m1's own link is still up (this is a min-links decision, not an m1 failure)" || fail "m1 unexpectedly down"
# ... but the bond is below min-links, so it forwards on NO member (active set empty).
[ "$(upcount)" -eq 0 ] && pass "show bond: the bond forwards on no member (below min-links)" || fail "expected 0 forwarding members, got $(upcount)"
[ "$(linkcol ${T}m1)" = up ] && [ "$(linkcol ${T}m0)" = down ] && pass "show bond: LINK says ${T}m1 is up and ${T}m0 down, IN-USE says neither carries traffic" || fail "LINK column: m0=$(linkcol ${T}m0) m1=$(linkcol ${T}m1)"
expect_show "show bond says why" "$SOCK" "is down \(below min-links\)" -- show bond
expect_noping "the bond is down: gen cannot reach the host despite m1's link being up (min-links 2)" $T-g 10.0.9.10

section "member restored: min-links 2 satisfied again, the bond forwards"
ip link set ${T}m0 up
sleep 1.0
[ "$(upcount)" -eq 2 ] && pass "both members up again" || fail "expected 2 members up, got $(upcount)"
expect_ping "with two members up again, reachability is restored" $T-g 10.0.9.10

section "the box is healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
