#!/usr/bin/env bash
# 478 - adding or removing a GRE tunnel is a live commit.
#
# A GRE tunnel has no port: it is a lookup key and an encapsulation on every
# worker. Adding one was still planned as "port restart: new port", and a port
# restart rebuilds the whole runner: every NIC closes, flows and NAT sessions
# are gone. Now the tunnel is created and removed on the running workers.
#
# The lab adds a tunnel on both routers and later removes it, by commit, while
# a 200 pps ping runs between two ports of the branch router that have nothing
# to do with the tunnel. Per commit it requires: the plan names no port
# restart, the ping loses nothing, and the unrelated port's receive counter did
# not start over. The tunnel the commit made has to work, with what the config
# puts on it: its routes, its MTU, and the hub's ingress filter (the filter is
# programmed before the tunnel exists, so it has to be pushed again after).
#
# Control, last: adding a real port IS a port restart and the same probe must
# see it. Without that the sections above could pass on a probe that sees nothing.
#
#   hostA 10.0.0.10 - la  gA  ua === ub  gB  w - hostW 10.9.0.10
#   px 10.0.7.10 - x  gA  y - py 10.0.6.10          (the unrelated pair)
source "$(dirname "$0")/../lib/common.sh"
T=e478
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (two routers with an underlay, no tunnel yet, and an unrelated port pair)"
nsadd $T-ha; nsadd $T-hw; nsadd $T-px; nsadd $T-py; nsadd $T-ps
vlink ${T}la $T-ha eth0; vlink ${T}w $T-hw eth0
vlink ${T}x $T-px eth0;  vlink ${T}y $T-py eth0
vlink ${T}s $T-ps eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-hw ip addr add 10.9.0.10/24 dev eth0; innns $T-hw ip route add default via 10.9.0.1
innns $T-px ip addr add 10.0.7.10/24 dev eth0; innns $T-px ip route add default via 10.0.7.1
innns $T-py ip addr add 10.0.6.10/24 dev eth0; innns $T-py ip route add default via 10.0.6.1
innns $T-ps ip addr add 10.0.5.10/24 dev eth0; innns $T-ps ip route add default via 10.0.5.1

# confs <tunnel: yes|no> <spare port on A: yes|no>
confs() {
	local tunA="" rtA="" tunB="" rtB="" spare=""
	if [ "$1" = yes ]; then
		tunA="gre0 { tunnel { source 192.168.80.1; destination 192.168.80.2; key 478; } mtu 1400; }"
		rtA="route 10.9.0.0/24 { tunnel gre0; }"
		tunB="gre0 { tunnel { source 192.168.80.2; destination 192.168.80.1; key 478; } mtu 1400; ingress-acl guard; }"
		rtB="route 10.0.0.0/24 { tunnel gre0; }"
	fi
	[ "$2" = yes ] && spare="${T}s { driver afpacket; address 10.0.5.1/24; }"
	cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}la { driver afpacket; address 10.0.0.1/24; }
    ${T}ua { driver afpacket; address 192.168.80.1/24; }
    ${T}x  { driver afpacket; address 10.0.7.1/24; }
    ${T}y  { driver afpacket; address 10.0.6.1/24; }
    $spare
    $tunA
}
routing { table main { $rtA } }
EOF
	cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub { driver afpacket; address 192.168.80.2/24; }
    ${T}w  { driver afpacket; address 10.9.0.1/24; ingress-acl guard; }
    $tunB
}
routing { table main { $rtB } }
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
EOF
}
confs no no
mkdir -p "$RUNDIR/state-a" "$RUNDIR/state-b"
start_teraplane "$RUNDIR/a.conf" "$SA" "$RUNDIR/state-a" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" "$RUNDIR/state-b" || { fail "teraplane B start"; finish; exit 1; }
http_server $T-hw 10.9.0.10 80 "hub-ok"
http_server $T-hw 10.9.0.10 23 "telnet-open"   # a listener, so "blocked" is the filter and not a closed port
expect_eventually "the unrelated pair forwards (px reaches py)" 10 \
	ip netns exec $T-px ping -c1 -W1 10.0.6.10
expect_fail "before: no tunnel, hostA does not reach hostW" ip netns exec $T-ha ping -c2 -i0.2 -W1 10.9.0.10

# rx_x: packets router A received on the unrelated port. The counter lives in
# the workers, so a rebuilt runner starts it from zero.
rx_x() {
	rc "$SA" -json show interfaces 2>/dev/null | python3 -c '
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

# live_commit <label>: load A's new config and commit it under the ping; require
# that the plan is a tunnel change and that the unrelated pair noticed nothing.
live_commit() {
	local label="$1" plan
	rc "$SA" config load "$RUNDIR/a.conf" >/dev/null 2>&1
	plan=$(rc "$SA" show diff 2>&1)
	if echo "$plan" | grep -q "tunnel"; then pass "$label: the plan has a tunnel change"
	else fail "$label: no tunnel change in the plan: $plan"; fi
	if echo "$plan" | grep -qi "port restart"; then fail "$label: planned as a port restart: $plan"
	else pass "$label: the plan names no port restart"; fi
	under_ping "$label" "$TERACTL" -socket "$SA" commit -comment "$label-478"
	[ "$CMD_RC" -eq 0 ] && pass "$label: commit accepted" || fail "$label: commit failed: $(cat "$RUNDIR/cmd-$label.txt")"
	if [ "$SENT" -ge 1000 ] && [ "$RCVD" -eq "$SENT" ]; then pass "$label: no ping lost on the unrelated pair ($RCVD of $SENT)"
	else fail "$label: the unrelated pair lost pings ($RCVD of $SENT)"; fi
	if [ "$RX_BEFORE" -ge 400 ] && [ "$RX_AFTER" -gt "$RX_BEFORE" ]; then pass "$label: the port's receive counter kept counting ($RX_BEFORE -> $RX_AFTER)"
	else fail "$label: the receive counter started over or is unreadable ($RX_BEFORE -> $RX_AFTER)"; fi
}

section "Add the tunnel by commit: hub first, then the branch under traffic"
confs yes no
rc "$SB" config load "$RUNDIR/b.conf" >/dev/null 2>&1
planB=$(rc "$SB" show diff 2>&1)
if echo "$planB" | grep -qi "port restart"; then fail "hub: adding the tunnel is planned as a port restart: $planB"
else pass "hub: the plan names no port restart"; fi
expect_ok "hub: commit accepted" rc "$SB" commit -comment "add-gre-478"
live_commit add

section "The tunnel a live commit made works, with its routes, its MTU and its filter"
expect_show "the branch lists the tunnel" "$SA" "gre0" -- show tunnels
expect_eventually "hostA reaches hostW through the new tunnel" 10 \
	ip netns exec $T-ha ping -c1 -W1 10.9.0.10
CAP="$RUNDIR/underlay.pcap"; capture $T-hw eth0 "icmp" "$RUNDIR/hw.pcap"
tcpdump -i ${T}ub -n --immediate-mode -w "$CAP" "ip proto 47" >/dev/null 2>&1 & UPID=$!; _PIDS+=($UPID)
sleep 0.5
_ping $T-ha "" 10.9.0.10 >/dev/null 2>&1
sleep 0.5; kill $UPID 2>/dev/null; wait $UPID 2>/dev/null; stop_capture
pcap_has "the underlay carries GRE with the key" "$CAP" "key=0x1de|key=478"
pcap_has "hostW sees hostA's echo request" "$RUNDIR/hw.pcap" "10\.0\.0\.10 > 10\.9\.0\.10: ICMP echo request"
# The tunnel MTU is 1400: a 1400-byte packet with DF fits, a 1401-byte one does not.
expect_ok   "a 1400-byte DF packet fits the tunnel"        innns $T-ha ping -c1 -W1 -M do -s 1372 10.9.0.10
expect_fail "a 1401-byte DF packet does not fit the tunnel" innns $T-ha ping -c1 -W1 -M do -s 1373 10.9.0.10
expect_http "hostA -> hostW:80 is allowed" $T-ha "http://10.9.0.10/"
h0=$(acl_hits "$SB" no-telnet)
expect_tcp_refused "hostA -> hostW:23 is blocked by the filter on the new tunnel" $T-ha 10.9.0.10 23
expect_acl_hit     "the blocked SYN hit the no-telnet term" "$SB" no-telnet "$h0"

section "Remove the tunnel by commit: branch under traffic, then the hub"
confs no no
live_commit remove
expect_noshow "the branch no longer lists the tunnel" "$SA" "gre0" -- show tunnels
expect_fail "hostA no longer reaches hostW" ip netns exec $T-ha ping -c2 -i0.2 -W1 10.9.0.10
rc "$SB" config load "$RUNDIR/b.conf" >/dev/null 2>&1
planB=$(rc "$SB" show diff 2>&1)
if echo "$planB" | grep -qi "port restart"; then fail "hub: removing the tunnel is planned as a port restart: $planB"
else pass "hub: the plan names no port restart"; fi
expect_ok "hub: commit accepted" rc "$SB" commit -comment "del-gre-478"

section "Add it again: a second tunnel on the same name works like the first"
confs yes no
rc "$SB" config load "$RUNDIR/b.conf" >/dev/null 2>&1
expect_ok "hub: commit accepted" rc "$SB" commit -comment "add-gre-again-478"
live_commit add-again
expect_eventually "hostA reaches hostW through the tunnel again" 10 \
	ip netns exec $T-ha ping -c1 -W1 10.9.0.10
h0=$(acl_hits "$SB" no-telnet)
expect_tcp_refused "hostA -> hostW:23 is still blocked on the tunnel made second" $T-ha 10.9.0.10 23
expect_acl_hit     "the blocked SYN hit the no-telnet term" "$SB" no-telnet "$h0"

section "control: a real port is a port restart, and the same probe sees it"
confs yes yes
rc "$SA" config load "$RUNDIR/a.conf" >/dev/null 2>&1
plan=$(rc "$SA" show diff 2>&1)
if echo "$plan" | grep -q "port restart: new port"; then pass "the plan says why"
else fail "the plan does not carry the reason: $plan"; fi
under_ping control "$TERACTL" -socket "$SA" commit -comment control-478
[ "$CMD_RC" -eq 0 ] && pass "control: commit accepted" || fail "control: commit failed: $(cat "$RUNDIR/cmd-control.txt")"
if [ "$RCVD" -lt "$SENT" ] || [ "$RX_AFTER" -lt "$RX_BEFORE" ]; then
	pass "the probe sees a real port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER)"
else
	fail "the probe did not see a port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER): the live checks above prove nothing"
fi
expect_eventually "the unrelated pair forwards again after the restart" 10 \
	ip netns exec $T-px ping -c1 -W1 10.0.6.10
expect_eventually "the tunnel forwards again after the restart" 15 \
	ip netns exec $T-ha ping -c1 -W1 10.9.0.10

section "sanity"
for s in "$SA" "$SB"; do
	if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero on $s"; else pass "panics counter is zero"; fi
done
finish
