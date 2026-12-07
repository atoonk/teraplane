#!/usr/bin/env bash
# 256 — NAT on a bond. The bond is the LAN-facing (nat inside) interface of a masquerading gateway; a host
# behind the bundle reaches a WAN server and its source is rewritten to the WAN address. Egress (inside->
# WAN) arrives over the members and is masqueraded; return (WAN->inside) is un-NAT'd and routed back out
# the bond (member-select). Proves stateful NAT attaches to and works across an aggregated interface, both
# directions.
#
#   host 10.0.9.10 ─ (bridge) ┬ e256m0 ┐ teraplane  bond0 10.0.9.1 (nat inside)
#                             └ e256m1 ┘        e256w 203.0.113.1 (nat outside) ─ WAN 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e256
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond0 = NAT inside; a WAN server on the outside)"
nsadd $T-w; nsadd $T-h
vlink ${T}w $T-w eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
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
    ${T}w  { driver afpacket; address 203.0.113.1/30; nat outside; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; nat inside; }
}
nat {
    masquerade lan { from 10.0.9.0/24; to 203.0.113.1; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1; innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1

section "inside traffic arriving over the bond members is masqueraded to the WAN"
CAP="$RUNDIR/wan.pcap"; capture $T-w eth0 "icmp" "$CAP"
innns $T-h ping -c3 -i0.3 -W1 203.0.113.2 >/dev/null 2>&1 && R=up || R=down
sleep 0.5; stop_capture
pcap_has  "the host's ping egresses masqueraded as the WAN address"        "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"
pcap_lacks "the host's real LAN source never leaks onto the WAN"           "$CAP" "10\.0\.9\.10 > 203\.0\.113\.2"
[ "$R" = up ] && pass "return traffic is un-NAT'd and routed back out the bond (ping succeeds)" || fail "the masqueraded flow did not complete"

section "the box is healthy"
s=$(rc "$SOCK" show nat 2>/dev/null | grep -c "10.0.9.10")
[ "${s:-0}" -ge 1 ] && pass "a NAT session exists for the host behind the bond" || info "nat session table: ${s:-0} (non-fatal)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
