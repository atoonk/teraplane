#!/usr/bin/env bash
# 255 — ACL on a bond. A bond is a first-class L3 interface, so an ingress/egress ACL attaches to it like
# any interface and applies regardless of which member link a frame arrived on. bond0 (the LAN) carries an
# ingress filter that denies telnet and permits web; the host behind the bundle can reach :80 through it
# but not :23, and the deny is counted. This proves feature attachment (ACL) works on an aggregated
# interface, and that filtering is member-independent.
#
#   host 10.0.9.10 ─ (bridge) ┬ e255m0 ┐ teraplane e255i ─ gen/server 10.0.0.10
#                             └ e255m1 ┘ bond0 10.0.9.1 (ingress-acl guard)
source "$(dirname "$0")/../lib/common.sh"
T=e255
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond0 LAN with an ingress ACL; a server on the far side)"
nsadd $T-s; nsadd $T-h
vlink ${T}i $T-s eth0
innns $T-s ip addr add 10.0.0.10/24 dev eth0; innns $T-s ip route add default via 10.0.0.1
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
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; ingress-acl guard; }
}
acl {
    filter guard {
        term no-telnet { protocol tcp; destination-port 23; count blk; action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-s 10.0.0.10 80 "server"
innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1; innns $T-s ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "the ingress ACL on the bond filters traffic arriving over the members"
expect_ping "baseline: host reaches the server host over the bond" $T-h 10.0.0.10
h=$(acl_hits "$SOCK" no-telnet)
CAP="$RUNDIR/s.pcap"; capture $T-s eth0 "tcp" "$CAP"
innns $T-h bash -c "nc -w1 10.0.0.10 23 </dev/null >/dev/null 2>&1; nc -w1 10.0.0.10 80 </dev/null >/dev/null 2>&1"
sleep 0.4; stop_capture
pcap_lacks "the denied telnet SYN did not reach the server (ACL on the bond)" "$CAP" "10\.0\.9\.10.* > 10\.0\.0\.10\.23"
pcap_has   "the permitted web SYN reached the server"                          "$CAP" "10\.0\.9\.10.* > 10\.0\.0\.10\.80"
[ "$(acl_hits "$SOCK" no-telnet)" -gt "${h:-0}" ] && pass "the bond's ACL counted the denied telnet" || fail "the ACL did not fire on bond ingress"

section "the box is healthy"
expect_http "the host can fetch http from the server through the bond" $T-h 10.0.0.10 80
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
