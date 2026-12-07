#!/usr/bin/env bash
# 485 - IS-IS through the Linux Control Plane, with real FRR isisd on both ends.
#
# IS-IS is not an IP protocol. Its PDUs ride directly on Ethernet as 802.3
# frames with an LLC header (FE FE 03) and no EtherType, so none of the punt
# points OSPF and BGP rely on (ARP, ND, 224.0.0.0/24, packets to the router)
# ever sees one. ethernet-input dropped them as not-ipv4: isisd on the twin
# sent hellos the neighbour heard and never heard one back, so the neighbour
# sat in Initializing and our side showed no neighbour at all, while the docs
# said IS-IS worked. No lab had ever started isisd.
#
# Two circuits between the same pair, so both frame shapes are on the wire:
#   untagged, LAN circuit       (hellos to 01:80:c2:00:00:15), IPv4 and IPv6
#   VLAN 100, point-to-point    (hellos to 09:00:2b:00:00:05), IPv4, metric 100
#
#   peer (FRR isisd, lo 203.0.113.5 + 2001:db8:5::5)
#     eth0      10.0.0.2 --e485a      [linux-cp]-- Teraplane --e485b [linux-cp]-- host 10.0.1.2
#     eth0.100  10.0.2.2 --e485a.100  [linux-cp]--    (FRR isisd on the twins)
#
# The host's subnet reaches the peer only as an IS-IS route (there is no static
# return route), so a ping proves LSPs crossed in both directions.
#
# The lab then makes the two circuits equal cost. zebra installs that as ONE
# kernel route with two hops and no interface of its own, and linux-cp looked
# its routes up by interface: the ECMP route was never imported, and the
# single-path route it replaced stayed in the RIB after the neighbour was gone.
# This lab found that; no lab before it had run an IGP over two links.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-420}   # a dozen convergence waits; a red run needs room to say which
source "$(dirname "$0")/../lib/common.sh"
[ -x /usr/lib/frr/isisd ] && [ -x /usr/lib/frr/zebra ] || { echo "SKIP: FRR with isisd not installed (apt install frr)"; exit $E2E_SKIP; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit $E2E_SKIP; }
frr_own_instance zebra isisd
T=e485
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"; TAPV="lcp-${T}a.100"; TAPB="lcp-${T}b"
# frr-owned runtime dirs on a path frr can traverse (the scratchpad is not)
FRR=/run/frr-${T}r; FRP=/run/frr-${T}p
frr_stop() { local d f; for d in "$FRR" "$FRP"; do for f in "$d"/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done; done; }
frr_stop; rm -rf "${FRR:?}" "${FRP:?}"; mkdir -p "$FRR" "$FRP"; chown frr:frr "$FRR" "$FRP"
vr() { vtysh --vty_socket "$FRR" -c "$1" 2>/dev/null; }
vp() { vtysh --vty_socket "$FRP" -c "$1" 2>/dev/null; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib_has() { rib | grep -qE "^$1"; }
rib_lacks() { ! rib_has "$1"; }
rib_via() { rib | grep -E "^$1" | grep -qF "$2"; }
rib_not_via() { rib_has "$1" && ! rib_via "$1" "$2"; }
# `show rib` prints one next hop per candidate; the forwarding table prints the set
fib() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fib_ecmp() { local l; l=$(fib | grep -E "$1") && grep -q ecmp <<<"$l" && grep -qF "$2" <<<"$l" && grep -qF "$3" <<<"$l"; }
peer_isis_route() { innns $T-p ip route show proto isis | grep -qE "^$1"; }

section "Topology: an FRR peer on a linux-cp trunk, a host on a second linux-cp interface"
nsadd $T-p; vlink ${T}a $T-p eth0
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip -6 addr add 2001:db8:0:a::2/64 dev eth0 nodad
innns $T-p ip link add link eth0 name eth0.100 type vlan id 100
innns $T-p ip link set eth0.100 up
innns $T-p ip addr add 10.0.2.2/24 dev eth0.100
innns $T-p ip addr add 203.0.113.5/32 dev lo
innns $T-p ip -6 addr add 2001:db8:5::5/128 dev lo
innns $T-p sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
nsadd $T-h; vlink ${T}b $T-h eth0
innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
innns $T-h ip -6 addr add 2001:db8:0:b::2/64 dev eth0 nodad; innns $T-h ip -6 route add default via 2001:db8:0:b::1
for i in ${T}a ${T}b; do ip link set $i arp off 2>/dev/null; sysctl -qw net.ipv4.conf.$i.rp_filter=1 2>/dev/null; done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8:0:a::1/64;
        linux-cp on;
        vlan 100 { address 10.0.2.1/24; linux-cp on; }
    }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:0:b::1/64; linux-cp on; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
wait_for 6 ip link show "$TAPV"
ip link show "$TAPA" >/dev/null 2>&1 && ip link show "$TAPV" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 \
  && pass "the three twins exist ($TAPA, $TAPV, $TAPB)" || { fail "twins missing"; ip -br link | grep lcp- | sed 's/^/  /'; finish; exit 1; }

section "FRR (zebra + isisd) starts on the twins and on the peer"
isis_conf() { # <dir> <system-id digit> <lan-if> <p2p-if> <passive-if>
	local d=$1
	printf 'log file %s/zebra.log\n' "$d" >"$d/zebra.conf"
	cat >"$d/isisd.conf" <<EOF
log file $d/isisd.log
hostname is$2
router isis LAB
 net 49.0001.0000.0000.000$2.00
 is-type level-2-only
 metric-style wide
 lsp-gen-interval 1
 spf-interval 1
!
interface $3
 ip router isis LAB
 ipv6 router isis LAB
 isis hello-interval 1
 isis hello-multiplier 3
!
interface $4
 ip router isis LAB
 isis network point-to-point
 isis metric 100
 isis hello-interval 1
 isis hello-multiplier 3
!
interface $5
 ip router isis LAB
 ipv6 router isis LAB
 isis passive
!
EOF
	chown frr:frr "$d"/*.conf
}
frr_start() { # <dir> [netns]   -P 0: no TCP vty, the unix socket is enough
	local d=$1 pre=()
	[ -n "${2:-}" ] && pre=(ip netns exec "$2")
	"${pre[@]}" /usr/lib/frr/zebra -d -f "$d/zebra.conf" -i "$d/zebra.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 2>"$d/zebra.err"
	wait_for 5 test -S "$d/zserv.api"
	"${pre[@]}" /usr/lib/frr/isisd -d -f "$d/isisd.conf" -i "$d/isisd.pid" -z "$d/zserv.api" --vty_socket "$d" -P 0 2>"$d/isisd.err"
	wait_for 5 test -f "$d/isisd.pid"
	# The daemons detach, so the harness cannot see them unless told: a lab the
	# watchdog aborts would otherwise leave zebra and isisd running in the root
	# namespace with routes installed.
	local f; for f in "$d"/zebra.pid "$d"/isisd.pid; do [ -f "$f" ] && _PIDS+=("$(cat "$f")"); done
}
isis_conf "$FRR" 1 "$TAPA" "$TAPV" "$TAPB"
isis_conf "$FRP" 2 eth0 eth0.100 lo
frr_start "$FRR"
frr_start "$FRP" $T-p
[ -f "$FRR/zebra.pid" ] && [ -f "$FRR/isisd.pid" ] && [ -f "$FRP/zebra.pid" ] && [ -f "$FRP/isisd.pid" ] \
  && pass "zebra + isisd running on the router's twins and on the peer" \
  || { fail "FRR did not start"; cat "$FRR"/*.err "$FRP"/*.err 2>/dev/null | sed 's/^/  /'; frr_stop; finish; exit 1; }

section "both adjacencies come Up, seen from both ends"
# Up on the peer alone is not enough to ask for: the peer reaches Initializing
# on our hellos by themselves. Up needs it to have seen itself in a hello WE
# sent after hearing one of its own, so each side is asserted separately.
# (the detail form: the table form runs a long interface name into the next column)
adj() { "$1" "show isis neighbor detail" | grep -qE "Interface: ${2//./\\.}, .*State: Up"; }
expect_eventually "router: LAN adjacency Up on $TAPA (the peer's hellos reached the twin)" 30 adj vr "$TAPA"
expect_eventually "peer: LAN adjacency Up on eth0" 30 adj vp eth0
expect_eventually "router: point-to-point adjacency Up on $TAPV (tagged hellos reached the VLAN twin)" 30 adj vr "$TAPV"
expect_eventually "peer: point-to-point adjacency Up on eth0.100" 30 adj vp eth0.100
grep -hE "Config Failed|failed to validate" "$FRR/isisd.log" "$FRP/isisd.log" >/dev/null 2>&1 \
  && { fail "isisd rejected part of its configuration"; grep -hE "Config Failed" "$FRR/isisd.log" "$FRP/isisd.log" | sed 's/^/  /'; } \
  || pass "isisd accepted its whole configuration on both routers"
[ "$FAIL" -gt 0 ] && { info "router neighbours:"; vr "show isis neighbor" | sed 's/^/    /'; info "peer neighbours:"; vp "show isis neighbor" | sed 's/^/    /'; }

section "the hand-off is counted as delivery, not as a drop"
c=$(drops)
echo "$c" | grep -iE "local-consumed" | grep -qE "[1-9]" && pass "local-consumed counts the IS-IS frames handed to the twins" \
  || { fail "no local-consumed count after two adjacencies formed"; echo "$c" | grep -iE "consumed|not-ipv4" | sed 's/^/  /'; }

section "IS-IS routes reach Teraplane's RIB and forward, IPv4 and IPv6"
# isisd builds its first LSP before any circuit is up and regenerates it on the
# DEFAULT 30 s timer, not the configured one (the same 30-31 s on two plain
# Linux routers), so the first routes need a longer wait than anything after.
expect_eventually "203.0.113.5/32 learned over IS-IS is in the RIB" 75 rib_has '203\.0\.113\.5/32'
expect_eventually "2001:db8:5::5/128 learned over IS-IS is in the RIB" 30 rib_has '2001:db8:5::5/128'
rib_via '203\.0\.113\.5/32' 10.0.0.2 && ! rib_via '203\.0\.113\.5/32' 10.0.2.2 \
  && pass "the IPv4 route uses the LAN circuit alone (10.0.0.2), not the metric-100 VLAN" \
  || { fail "203.0.113.5/32 is not a single path through 10.0.0.2"; rib | sed 's/^/  /'; }
expect_eventually "peer learned the host subnet 10.0.1.0/24 from our LSP" 30 peer_isis_route '10\.0\.1\.0/24'
expect_eventually "host reaches the peer's IPv4 loopback through Teraplane" 15 ip netns exec $T-h ping -c1 -W1 203.0.113.5
expect_eventually "host reaches the peer's IPv6 loopback through Teraplane" 15 ip netns exec $T-h ping -6 -c1 -W1 2001:db8:5::5

section "the LAN circuit fails over to the VLAN circuit and comes back"
# Remove IS-IS from the peer's untagged interface only. The point-to-point
# circuit on VLAN 100 is then the one path, so the route must move to 10.0.2.2:
# that is a route carried by tagged IS-IS frames alone.
vtysh --vty_socket "$FRP" -c "configure terminal" -c "interface eth0" -c "no ip router isis LAB" -c "no ipv6 router isis LAB" >/dev/null 2>&1
expect_eventually "203.0.113.5/32 moved to the VLAN circuit (10.0.2.2)" 30 rib_via '203\.0\.113\.5/32' 10.0.2.2
expect_eventually "host still reaches 203.0.113.5, now over VLAN 100" 15 ip netns exec $T-h ping -c1 -W1 203.0.113.5
vtysh --vty_socket "$FRP" -c "configure terminal" -c "interface eth0" -c "ip router isis LAB" -c "ipv6 router isis LAB" \
  -c "isis hello-interval 1" -c "isis hello-multiplier 3" >/dev/null 2>&1
expect_eventually "router: LAN adjacency Up again on $TAPA" 30 adj vr "$TAPA"
expect_eventually "203.0.113.5/32 is back on the LAN circuit alone (10.0.0.2)" 30 rib_not_via '203\.0\.113\.5/32' 10.0.2.2

section "equal cost: both circuits carry the route"
# Metric 10 on the VLAN circuit, both ends: the two circuits now tie.
metric() { vtysh --vty_socket "$1" -c "configure terminal" -c "interface $2" -c "isis metric $3" >/dev/null 2>&1; }
metric "$FRR" "$TAPV" 10; metric "$FRP" eth0.100 10
expect_eventually "the kernel holds 203.0.113.5 as one route with two hops" 30 sh -c "ip route show 203.0.113.5 | grep -c nexthop | grep -qx 2"
expect_eventually "203.0.113.5/32 is installed through both 10.0.0.2 and 10.0.2.2" 30 fib_ecmp '203\.0\.113\.5/32' 10.0.0.2 10.0.2.2
[ "$FAIL" -gt 0 ] && { ip route show 203.0.113.5 | sed 's/^/  kernel: /'; fib | grep -E '203\.0\.113' | sed 's/^/  fib: /'; }
expect_eventually "host reaches 203.0.113.5 over the equal-cost pair" 15 ip netns exec $T-h ping -c1 -W1 203.0.113.5

section "the peer going away withdraws the routes, and its return restores them"
# The route withdrawn here is the two-hop one: its deletion is the notification
# the import used to skip.
innns $T-p ip link set eth0 down
expect_eventually "203.0.113.5/32 left the RIB after the hold time" 30 rib_lacks '203\.0\.113\.5/32'
expect_eventually "2001:db8:5::5/128 left the RIB too" 30 rib_lacks '2001:db8:5::5/128'
innns $T-p ip link set eth0 up; innns $T-p ip link set eth0.100 up
expect_eventually "router: LAN adjacency Up after the peer returned" 40 adj vr "$TAPA"
expect_eventually "router: point-to-point adjacency Up after the peer returned" 40 adj vr "$TAPV"
expect_eventually "203.0.113.5/32 is back through both circuits" 40 fib_ecmp '203\.0\.113\.5/32' 10.0.0.2 10.0.2.2
expect_eventually "host reaches 203.0.113.5 again" 30 ip netns exec $T-h ping -c1 -W1 203.0.113.5
expect_eventually "host reaches 2001:db8:5::5 again" 30 ip netns exec $T-h ping -6 -c1 -W1 2001:db8:5::5

section "healthy"
if drops | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
frr_stop; rm -rf "${FRR:?}" "${FRP:?}"
finish
