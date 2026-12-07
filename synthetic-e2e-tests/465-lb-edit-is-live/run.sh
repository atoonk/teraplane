#!/usr/bin/env bash
# 465 - a load-balancer edit by commit reaches the workers without a port restart.
#
# Every load-balancer difference used to be planned as a port restart, and a
# port restart rebuilds the whole runner: all ports close, flows and NAT
# sessions are gone. A backend drained with `weight 0` cost an X550 router
# 8.9 s of forwarding on every interface. Every load-balancer edit is now
# pushed to the running workers, the last VIP removed and the first one added
# included: the lb nodes are always in the graph, and a commit turns them on
# and off.
#
# The lab drains a backend, restores it, adds and removes a second VIP, then
# removes the last VIP and adds it back, each by commit while a 200 pps ping
# runs between two ports that have nothing to do with the load balancer. Per
# commit it requires: the plan names no port restart, the ping loses nothing,
# the unrelated port's receive counter did not start over, and the backends
# see the traffic split the new config asks for.
#
# Control: a port added IS a port restart, and the same probe must see it
# (lost pings or a counter that started over). Without that the other
# sections could pass on a probe that sees nothing. It runs while no VIP is
# configured, so the first VIP that follows is added to a router that started
# with the lb nodes off; added to the one that started with a VIP it would
# balance even if the commit turned nothing on.
#
#   cli       10.0.9.10 --- c   teraplane   b --- bridge --- b1 .11, b2 .12 (VIP on lo)
#   px       10.0.7.10 --- x           y --- py 10.0.6.10
source "$(dirname "$0")/../lib/common.sh"
T=e465
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
VIP=10.0.8.100; VPORT=9999

section "Topology (client, two DSR backends, and an unrelated port pair)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2; nsadd $T-px; nsadd $T-py
vlink ${T}c $T-cli eth0
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
vlink ${T}x $T-px eth0
innns $T-px ip addr add 10.0.7.10/24 dev eth0; innns $T-px ip route add default via 10.0.7.1
vlink ${T}y $T-py eth0
innns $T-py ip addr add 10.0.6.10/24 dev eth0; innns $T-py ip route add default via 10.0.6.1
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.8.1$i/24 dev eth0; innns $ns ip route add default via 10.0.8.1
	innns $ns sysctl -qw net.ipv4.conf.all.arp_ignore=1 2>/dev/null
	innns $ns ip addr add $VIP/32 dev lo
	i=$((i+1))
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
    ${T}x { driver afpacket; address 10.0.7.1/24; }
    ${T}y { driver afpacket; address 10.0.6.1/24; }
}
routing { table main { } }
loadbalancer {
    vip svc { address $VIP; protocol udp; port $VPORT; mode dsr-l2; backend 10.0.8.11; backend 10.0.8.12; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
for b in b1 b2; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done
expect_eventually "the unrelated pair forwards (px reaches py)" 10 \
	ip netns exec $T-px ping -c1 -W1 10.0.6.10

# rx_x: packets the router received on the unrelated port. The counter lives
# in the workers, so a rebuilt runner starts it from zero.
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

# split: 60 new UDP flows at the VIP; sets N1 and N2 to the number each
# backend received. New source ports every call: the balancer pins a flow it
# has seen to its backend (a drained backend keeps its connections), so only
# flows it has not seen show the weights now in force.
SPORT=20000
split() {
	local q1 q2
	SPORT=$((SPORT+100))
	ip netns exec $T-b1 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/s1.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q1=$!
	ip netns exec $T-b2 tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/s2.pcap" "udp and dst port $VPORT" >/dev/null 2>&1 & q2=$!
	sleep 0.5
	innns $T-cli python3 -c "from scapy.all import IP,UDP,send
for i in range(60): send(IP(dst='$VIP')/UDP(sport=$SPORT+i,dport=$VPORT)/b'x', verbose=0)" 2>/dev/null
	sleep 0.5
	kill $q1 $q2 2>/dev/null; wait $q1 $q2 2>/dev/null
	N1=$(tcpdump -n -r "$RUNDIR/s1.pcap" 2>/dev/null | wc -l)
	N2=$(tcpdump -n -r "$RUNDIR/s2.pcap" 2>/dev/null | wc -l)
}

# under_ping <label> <command...>: run the command 1.5 s into a 6 s, 200 pps
# ping from px to py. Sets SENT, RCVD, RX_BEFORE, RX_AFTER and CMD_RC.
under_ping() {
	local label="$1"; shift
	# 400 packets first, so a counter that starts over reads lower than before.
	innns $T-px ping -q -i 0.005 -c 400 -W 1 10.0.6.10 >/dev/null 2>&1
	RX_BEFORE=$(rx_x)
	innns $T-px ping -q -i 0.005 -c 1200 -W 1 10.0.6.10 >"$RUNDIR/ping-$label.txt" 2>&1 &
	local pp=$!
	sleep 1.5
	"$@" >"$RUNDIR/cmd-$label.txt" 2>&1; CMD_RC=$?
	RX_AFTER=$(rx_x)
	wait $pp
	SENT=$(grep -oE '^[0-9]+ packets transmitted' "$RUNDIR/ping-$label.txt" | grep -oE '^[0-9]+')
	RCVD=$(grep -oE '[0-9]+ received' "$RUNDIR/ping-$label.txt" | grep -oE '^[0-9]+')
	SENT=${SENT:-0}; RCVD=${RCVD:-0}
	info "$label: ping $RCVD of $SENT, rx on ${T}x $RX_BEFORE -> $RX_AFTER, commit rc=$CMD_RC"
}

# live_commit <label>: commit the candidate under the ping and require that
# nothing on the unrelated pair noticed.
live_commit() {
	local label="$1" plan
	plan=$(rc "$SOCK" show diff 2>&1)
	if echo "$plan" | grep -q "loadbalancer"; then pass "$label: the plan has a loadbalancer change"
	else fail "$label: no loadbalancer change in the plan: $plan"; fi
	if echo "$plan" | grep -q "port restart"; then fail "$label: planned as a port restart: $plan"
	else pass "$label: the plan names no port restart"; fi
	under_ping "$label" "$TERACTL" -socket "$SOCK" commit -comment "$label-465"
	[ "$CMD_RC" -eq 0 ] && pass "$label: commit accepted" || fail "$label: commit failed: $(cat "$RUNDIR/cmd-$label.txt")"
	if [ "$SENT" -ge 1000 ] && [ "$RCVD" -eq "$SENT" ]; then pass "$label: no ping lost on the unrelated pair ($RCVD of $SENT)"
	else fail "$label: the unrelated pair lost pings ($RCVD of $SENT)"; fi
	if [ "$RX_BEFORE" -ge 400 ] && [ "$RX_AFTER" -gt "$RX_BEFORE" ]; then pass "$label: the port's receive counter kept counting ($RX_BEFORE -> $RX_AFTER)"
	else fail "$label: the receive counter started over or is unreadable ($RX_BEFORE -> $RX_AFTER)"; fi
}

section "baseline: both backends serve"
split
info "be1 $N1, be2 $N2 of 60"
[ "$N1" -ge 1 ] && [ "$N2" -ge 1 ] && [ $((N1+N2)) -eq 60 ] && pass "both backends receive flows ($N1 + $N2 = 60)" \
	|| fail "baseline split is $N1 + $N2, want 60 over both"

section "drain be2 (weight 0) by commit, under traffic on the unrelated pair"
expect_ok "set weight 0" rc "$SOCK" set loadbalancer vip svc backend 10.0.8.12 weight 0
live_commit drain
split
[ "$N1" -eq 60 ] && [ "$N2" -eq 0 ] && pass "every new flow goes to be1 after the drain (60 / 0)" \
	|| fail "after the drain new flows split $N1 / $N2, want 60 / 0"

section "restore be2 with weight 3"
expect_ok "set weight 3" rc "$SOCK" set loadbalancer vip svc backend 10.0.8.12 weight 3
live_commit reweight
split
[ "$N2" -gt "$N1" ] && [ $((N1+N2)) -eq 60 ] && pass "be2 takes the larger share at weight 3 ($N1 / $N2)" \
	|| fail "after weight 3 the split is $N1 / $N2, want be2 ahead"

section "add and remove a VIP beside the first"
expect_ok "set a second vip" rc "$SOCK" set loadbalancer vip two address 10.0.8.101
expect_ok "its protocol" rc "$SOCK" set loadbalancer vip two protocol udp
expect_ok "its port" rc "$SOCK" set loadbalancer vip two port 7777
expect_ok "its backend" rc "$SOCK" set loadbalancer vip two backend 10.0.8.11
live_commit second-vip
expect_show "the second VIP is programmed" "$SOCK" "10.0.8.101" -- show loadbalancer
expect_ok "delete the second vip" rc "$SOCK" delete loadbalancer vip two
live_commit second-vip-gone
split
[ $((N1+N2)) -eq 60 ] && pass "the first VIP still serves all 60 flows ($N1 / $N2)" || fail "the first VIP lost flows ($N1 / $N2)"

section "remove the last VIP by commit: the lb nodes go off, the ports stay open"
expect_ok "delete the last vip" rc "$SOCK" delete loadbalancer vip svc
live_commit last-vip-gone
split
[ "$N1" -eq 0 ] && [ "$N2" -eq 0 ] && pass "nothing is balanced with no VIP (0 / 0)" \
	|| fail "flows still reach the backends with no VIP configured ($N1 / $N2)"

# The router has no VIP now, so the restart also leaves it as one that
# started without a load balancer: the lb nodes are off from the start, and
# the section after this one has to turn them on.
section "control: a real port added is a port restart, and the same probe sees it"
ip link add ${T}z type veth peer name ${T}zb; ip link set ${T}z up; ip link set ${T}zb up
_LINK+=("${T}z")
expect_ok "set the new port's driver" rc "$SOCK" set interfaces ${T}z driver afpacket
expect_ok "set the new port's address" rc "$SOCK" set interfaces ${T}z address 10.0.5.1/24
plan=$(rc "$SOCK" show diff 2>&1)
if echo "$plan" | grep -q "port restart: new port; all ports"; then pass "the plan says why and what it costs"
else fail "a new port is not planned as a port restart with its reason; the control needs another change: $plan"; fi
under_ping control "$TERACTL" -socket "$SOCK" commit -comment control-465
[ "$CMD_RC" -eq 0 ] && pass "control: commit accepted" || fail "control: commit failed: $(cat "$RUNDIR/cmd-control.txt")"
if [ "$RCVD" -lt "$SENT" ] || [ "$RX_AFTER" -lt "$RX_BEFORE" ]; then
	pass "the probe sees a real port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER)"
else
	fail "the probe did not see a port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER): the live checks above prove nothing"
fi
expect_eventually "the unrelated pair forwards again after the restart" 10 \
	ip netns exec $T-px ping -c1 -W1 10.0.6.10

section "add the first VIP by commit, on a router that started without one"
expect_ok "set the vip" rc "$SOCK" set loadbalancer vip svc address $VIP
expect_ok "its protocol" rc "$SOCK" set loadbalancer vip svc protocol udp
expect_ok "its port" rc "$SOCK" set loadbalancer vip svc port $VPORT
expect_ok "its mode" rc "$SOCK" set loadbalancer vip svc mode dsr-l2
expect_ok "its first backend" rc "$SOCK" set loadbalancer vip svc backend 10.0.8.11
expect_ok "its second backend" rc "$SOCK" set loadbalancer vip svc backend 10.0.8.12
# The restart emptied the neighbour table; the backends make themselves known
# again, as they did at the start, so a flow is not lost to an ARP in flight.
for b in b1 b2; do innns $T-$b ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; done
live_commit first-vip
split
[ "$N1" -ge 1 ] && [ "$N2" -ge 1 ] && [ $((N1+N2)) -eq 60 ] && pass "the first VIP balances over both backends ($N1 + $N2 = 60)" \
	|| fail "the first VIP added by commit splits $N1 + $N2, want 60 over both"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
