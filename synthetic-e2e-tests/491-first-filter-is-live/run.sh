#!/usr/bin/env bash
# 491 - the first filter attached, and the last one removed, do not restart the ports.
#
# The filter nodes used to be put in the graph only when the router started
# with a filter attached. Attaching the first one in a direction, or removing
# the last, was therefore a port restart: every port closed and reopened. On
# an X550 that is 8.7 s without a link, and with a routing daemon on a
# linux-cp interface an OSPF adjacency was gone for up to a minute, for one
# `ingress-acl` line. The nodes are now always in the graph and a commit
# switches them onto the path.
#
# The lab attaches and removes filters by commit while a 200 pps ping crosses
# the router. Per commit it requires: the plan names no port restart, the ping
# loses nothing, the port's receive counter did not start over, and the
# filter does what the new config says, on IPv4 and IPv6: what it denies
# stops arriving, the rest still arrives.
#
# Control, last: a port added IS a port restart, and the same probe must see
# it. Without that the sections before it could pass on a probe that sees
# nothing.
#
# What this lab cannot show is the link staying up. A veth keeps its carrier
# when the socket on it is reopened, and the twin of an unchanged port is
# kept across a restart: the twin's ifindex and link events read the same for
# a live commit and for the control (both are printed, neither is judged).
# The carrier is measured on a real NIC.
#
#   px 10.0.7.10, 2001:db8:7::10 --- x [linux-cp]   teraplane   y [linux-cp] --- py 10.0.6.10, 2001:db8:6::10
source "$(dirname "$0")/../lib/common.sh"
T=e491
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
TAPX="lcp-${T}x"
P4=10.0.6.10; P6=2001:db8:6::10

section "Topology (two hosts either side of a router with linux-cp on both ports)"
nsadd $T-px; nsadd $T-py
vlink ${T}x $T-px eth0
innns $T-px ip addr add 10.0.7.10/24 dev eth0; innns $T-px ip route add default via 10.0.7.1
innns $T-px ip -6 addr add 2001:db8:7::10/64 dev eth0 nodad; innns $T-px ip -6 route add default via 2001:db8:7::1
vlink ${T}y $T-py eth0
innns $T-py ip addr add $P4/24 dev eth0; innns $T-py ip route add default via 10.0.6.1
innns $T-py ip -6 addr add $P6/64 dev eth0 nodad; innns $T-py ip -6 route add default via 2001:db8:6::1
# The wire ends are Teraplane's: the host kernel must neither answer on them
# nor forward what it also receives there.
for i in ${T}x ${T}y; do
	ip link set $i arp off 2>/dev/null
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv4.conf.$i.rp_filter=1 net.ipv6.conf.$i.disable_ipv6=1 2>/dev/null
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}x { driver afpacket; address 10.0.7.1/24; address 2001:db8:7::1/64; linux-cp on; }
    ${T}y { driver afpacket; address 10.0.6.1/24; address 2001:db8:6::1/64; linux-cp on; }
}
routing { table main { } }
acl {
    filter fin  { term no9  { protocol udp; destination-port 9;  action deny; } default-action permit; }
    filter fout { term no10 { protocol udp; destination-port 10; action deny; } default-action permit; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
wait_for 6 ip link show "$TAPX"
ip link show "$TAPX" >/dev/null 2>&1 && pass "the twin $TAPX exists" || { fail "no twin $TAPX"; finish; exit 1; }
expect_eventually "px reaches py over IPv4" 10 ip netns exec $T-px ping -c1 -W1 $P4
expect_eventually "px reaches py over IPv6" 10 ip netns exec $T-px ping -6 -c1 -W1 $P6

# rx_x: packets the router received on the port. The counter lives in the
# workers, so a rebuilt runner starts it from zero.
rx_x() {
	rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
if isinstance(d, dict):
    d = d.get("result", d)
if isinstance(d, dict):
    d = d.get("interfaces", [])
for i in d:
    if i.get("name") == sys.argv[1]:
        print(i.get("rxPackets", -1)); break
else:
    print(-1)' ${T}x
}
twin_index() { cat /sys/class/net/$TAPX/ifindex 2>/dev/null || echo 0; }

# arrived <4|6> : UDP datagrams py has received for a port nothing listens on.
# Nothing listens on any port there, so this counts every datagram that
# crossed the router.
arrived() {
	if [ "$1" = 4 ]; then
		innns $T-py awk '/^Udp:/ { if (!c) { for (i = 1; i <= NF; i++) if ($i == "NoPorts") c = i } else print $c }' /proc/net/snmp
	else
		innns $T-py awk '$1 == "Udp6NoPorts" { print $2 }' /proc/net/snmp6
	fi
}
# crossed <4|6> <port> : send 20 datagrams from px to py and print how many arrived.
crossed() {
	local fam=$1 port=$2 dst=$P4 a0
	[ "$fam" = 6 ] && dst=$P6
	a0=$(arrived $fam)
	innns $T-px python3 -c '
import socket, sys, time
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
for i in range(20):
    s.sendto(b"x", (sys.argv[2], int(sys.argv[3])))
    time.sleep(0.01)' $fam $dst $port
	sleep 0.3
	echo $(( $(arrived $fam) - a0 ))
}
# expect_ports <label> <want port 9> <want port 10> : on both families.
expect_ports() {
	local label="$1" w9=$2 w10=$3 fam g9 g10
	for fam in 4 6; do
		g9=$(crossed $fam 9); g10=$(crossed $fam 10)
		if [ "$g9" = "$w9" ] && [ "$g10" = "$w10" ]; then pass "$label, IPv$fam: port 9 $g9 of 20, port 10 $g10 of 20"
		else fail "$label, IPv$fam: port 9 $g9 of 20 (want $w9), port 10 $g10 of 20 (want $w10)"; fi
	done
}

# under_ping <label> <command...>: run the command 1.5 s into a 6 s, 200 pps
# ping from px to py. Sets SENT, RCVD, RX_BEFORE, RX_AFTER, IDX_BEFORE,
# IDX_AFTER, EVENTS (link events on the twin) and CMD_RC.
under_ping() {
	local label="$1"; shift
	# 400 packets first, so a counter that starts over reads lower than before.
	innns $T-px ping -q -i 0.005 -c 400 -W 1 $P4 >/dev/null 2>&1
	RX_BEFORE=$(rx_x); IDX_BEFORE=$(twin_index)
	ip monitor link >"$RUNDIR/mon-$label.txt" 2>&1 &
	local mp=$!
	innns $T-px ping -q -i 0.005 -c 1200 -W 1 $P4 >"$RUNDIR/ping-$label.txt" 2>&1 &
	local pp=$!
	sleep 1.5
	"$@" >"$RUNDIR/cmd-$label.txt" 2>&1; CMD_RC=$?
	RX_AFTER=$(rx_x)
	wait $pp
	IDX_AFTER=$(twin_index)
	kill $mp 2>/dev/null; wait $mp 2>/dev/null
	EVENTS=$(grep -c "lcp-${T}" "$RUNDIR/mon-$label.txt")
	SENT=$(grep -oE '^[0-9]+ packets transmitted' "$RUNDIR/ping-$label.txt" | grep -oE '^[0-9]+')
	RCVD=$(grep -oE '[0-9]+ received' "$RUNDIR/ping-$label.txt" | grep -oE '^[0-9]+')
	SENT=${SENT:-0}; RCVD=${RCVD:-0}
	info "$label: ping $RCVD of $SENT, rx on ${T}x $RX_BEFORE -> $RX_AFTER, twin ifindex $IDX_BEFORE -> $IDX_AFTER, $EVENTS link events on the twins, commit rc=$CMD_RC"
}

# live_commit <label>: commit the candidate under the ping and require that
# the traffic did not notice.
live_commit() {
	local label="$1" plan
	plan=$(rc "$SOCK" show diff 2>&1)
	if echo "$plan" | grep -q "acl"; then pass "$label: the plan has a filter change"
	else fail "$label: no filter change in the plan: $plan"; fi
	if echo "$plan" | grep -q "port restart"; then fail "$label: planned as a port restart: $plan"
	else pass "$label: the plan names no port restart"; fi
	under_ping "$label" "$TERACTL" -socket "$SOCK" commit -comment "$label-491"
	[ "$CMD_RC" -eq 0 ] && pass "$label: commit accepted" || fail "$label: commit failed: $(cat "$RUNDIR/cmd-$label.txt")"
	if [ "$SENT" -ge 1000 ] && [ "$RCVD" -eq "$SENT" ]; then pass "$label: no ping lost ($RCVD of $SENT)"
	else fail "$label: pings lost ($RCVD of $SENT)"; fi
	if [ "$RX_BEFORE" -ge 400 ] && [ "$RX_AFTER" -gt "$RX_BEFORE" ]; then pass "$label: the port's receive counter kept counting ($RX_BEFORE -> $RX_AFTER)"
	else fail "$label: the receive counter started over or is unreadable ($RX_BEFORE -> $RX_AFTER)"; fi
}

section "baseline: no filter attached, everything crosses"
expect_ports "no filter" 20 20

section "the first ingress filter, by commit, under traffic"
expect_ok "attach fin to ${T}x ingress" rc "$SOCK" set interfaces ${T}x ingress-acl fin
live_commit first-ingress
expect_ports "fin on ingress" 0 20

section "the first egress filter"
expect_ok "attach fout to ${T}y egress" rc "$SOCK" set interfaces ${T}y egress-acl fout
live_commit first-egress
expect_ports "fin on ingress and fout on egress" 0 0

section "the last ingress filter removed (the egress one stays)"
expect_ok "detach fin" rc "$SOCK" delete interfaces ${T}x ingress-acl fin
live_commit last-ingress
expect_ports "fout on egress only" 20 0

section "the last egress filter removed: no filter attached anywhere"
expect_ok "detach fout" rc "$SOCK" delete interfaces ${T}y egress-acl fout
live_commit last-egress
expect_ports "no filter again" 20 20

section "both directions in one commit, and both removed in one commit"
expect_ok "attach fin" rc "$SOCK" set interfaces ${T}x ingress-acl fin
expect_ok "attach fout" rc "$SOCK" set interfaces ${T}y egress-acl fout
live_commit both-on
expect_ports "both attached at once" 0 0
expect_ok "detach fin" rc "$SOCK" delete interfaces ${T}x ingress-acl fin
expect_ok "detach fout" rc "$SOCK" delete interfaces ${T}y egress-acl fout
live_commit both-off
expect_ports "both removed at once" 20 20

section "control: a real port added is a port restart, and the same probe sees it"
ip link add ${T}z type veth peer name ${T}zb; ip link set ${T}z up; ip link set ${T}zb up
_LINK+=("${T}z")
expect_ok "set the new port's driver" rc "$SOCK" set interfaces ${T}z driver afpacket
expect_ok "set the new port's address" rc "$SOCK" set interfaces ${T}z address 10.0.9.1/24
plan=$(rc "$SOCK" show diff 2>&1)
if echo "$plan" | grep -q "port restart"; then pass "the plan names a port restart"
else fail "a new port is not planned as a port restart; the control needs another change: $plan"; fi
under_ping control "$TERACTL" -socket "$SOCK" commit -comment control-491
[ "$CMD_RC" -eq 0 ] && pass "control: commit accepted" || fail "control: commit failed: $(cat "$RUNDIR/cmd-control.txt")"
if [ "$RCVD" -lt "$SENT" ] || [ "$RX_AFTER" -lt "$RX_BEFORE" ]; then
	pass "the probe sees a real port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER)"
else
	fail "the probe did not see a port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER): the live checks above prove nothing"
fi
expect_eventually "px reaches py again after the restart" 10 ip netns exec $T-px ping -c1 -W1 $P4
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
