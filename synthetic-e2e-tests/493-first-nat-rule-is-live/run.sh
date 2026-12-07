#!/usr/bin/env bash
# 493 - the first NAT rule and the last are applied by commit, without a port restart.
#
# The NAT node used to be in the graph only on a router that started with a
# NAT rule, so the first rule and the removal of the last were each a port
# restart: every port closed and reopened. The node is now in every graph,
# and the commit that adds the first rule puts it on the input arc in the same
# step as the rules (and builds the session store a masquerade rule needs);
# the commit that removes the last rule takes it off.
#
# The lab commits each of those while a 200 pps ping runs between two ports
# that have no NAT role. Per commit it requires: the plan names no port
# restart, the ping loses nothing, the unrelated port's receive counter did
# not start over, and the new config does what it says:
#
#   - pw has no route back to the client's subnet, so the client reaches it
#     only when its source is translated to an address pw has a route to.
#     No rule: unreachable, and pw sees the client's own address.
#   - static-nat: reachable, pw sees the external address, and pw can open
#     toward the external address (the reverse direction of the same rule).
#   - masquerade: reachable, pw sees the router's outside address. The reply
#     comes back through the session the commit's own store holds.
#   - last rule removed: unreachable again, and the external address is gone.
#
# Control, last: a port added IS a port restart, and the same probe must see
# it (lost pings or a counter that started over).
#
#   cli 10.0.9.10 --- c (inside)   teraplane   w (outside) --- pw 10.0.8.10 (no default route)
#   px  10.0.7.10 --- x                        y            --- py 10.0.6.10
source "$(dirname "$0")/../lib/common.sh"
T=e493
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
CLI=10.0.9.10; PW=10.0.8.10; EXT=198.51.100.50; OUT=10.0.8.1
P4=10.0.6.10

section "Topology (a client and a server either side of the NAT, and an unrelated port pair)"
nsadd $T-cli; nsadd $T-pw; nsadd $T-px; nsadd $T-py
vlink ${T}c $T-cli eth0
innns $T-cli ip addr add $CLI/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1
vlink ${T}w $T-pw eth0
innns $T-pw ip addr add $PW/24 dev eth0
# No route back to the client's subnet: only a translated source is answered.
# The external address of the static rule is routed to the router, as a
# provider would route it.
innns $T-pw ip route add $EXT/32 via $OUT
vlink ${T}x $T-px eth0
innns $T-px ip addr add 10.0.7.10/24 dev eth0; innns $T-px ip route add default via 10.0.7.1
vlink ${T}y $T-py eth0
innns $T-py ip addr add $P4/24 dev eth0; innns $T-py ip route add default via 10.0.6.1

# mkconf <file> <c attributes> <w attributes> <nat block or nothing>
mkconf() {
	cat >"$1" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; $2 }
    ${T}w { driver afpacket; address $OUT/24; $3 }
    ${T}x { driver afpacket; address 10.0.7.1/24; }
    ${T}y { driver afpacket; address 10.0.6.1/24; }
}
routing { table main { } }
$4
EOF
}
STATIC="static-nat pin { internal $CLI; external $EXT; }"
MASQ="masquerade out { from 10.0.9.0/24; to $OUT; }"
mkconf "$RUNDIR/teraplane.conf" "" "" ""
mkconf "$RUNDIR/plain.conf"  "" "" ""
mkconf "$RUNDIR/static.conf" "nat inside;" "nat outside;" "nat { $STATIC }"
mkconf "$RUNDIR/masq.conf"   "nat inside;" "nat outside;" "nat { $MASQ }"
mkconf "$RUNDIR/both.conf"   "nat inside;" "nat outside;" "nat { $STATIC $MASQ }"

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-pw ping -c1 -W1 $OUT >/dev/null 2>&1
innns $T-cli ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
expect_eventually "the unrelated pair forwards (px reaches py)" 10 \
	ip netns exec $T-px ping -c1 -W1 $P4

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

# under_ping <label> <command...>: run the command 1.5 s into a 6 s, 200 pps
# ping from px to py. Sets SENT, RCVD, RX_BEFORE, RX_AFTER and CMD_RC.
under_ping() {
	local label="$1"; shift
	# 400 packets first, so a counter that starts over reads lower than before.
	innns $T-px ping -q -i 0.005 -c 400 -W 1 $P4 >/dev/null 2>&1
	RX_BEFORE=$(rx_x)
	innns $T-px ping -q -i 0.005 -c 1200 -W 1 $P4 >"$RUNDIR/ping-$label.txt" 2>&1 &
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

# live_commit <label> <config file>: load the file, commit it under the ping,
# and require that the unrelated pair did not notice.
live_commit() {
	local label="$1" file="$2" plan
	rc "$SOCK" config load "$file" >/dev/null 2>&1 || { fail "$label: config load failed"; return; }
	plan=$(rc "$SOCK" show diff 2>&1)
	if echo "$plan" | grep -qw "nat"; then pass "$label: the plan has a nat change"
	else fail "$label: no nat change in the plan: $plan"; fi
	if echo "$plan" | grep -q "port restart"; then fail "$label: planned as a port restart: $plan"
	else pass "$label: the plan names no port restart"; fi
	under_ping "$label" "$TERACTL" -socket "$SOCK" commit -comment "$label-493"
	[ "$CMD_RC" -eq 0 ] && pass "$label: commit accepted" || fail "$label: commit failed: $(cat "$RUNDIR/cmd-$label.txt")"
	if [ "$SENT" -ge 1000 ] && [ "$RCVD" -eq "$SENT" ]; then pass "$label: no ping lost on the unrelated pair ($RCVD of $SENT)"
	else fail "$label: the unrelated pair lost pings ($RCVD of $SENT)"; fi
	if [ "$RX_BEFORE" -ge 400 ] && [ "$RX_AFTER" -gt "$RX_BEFORE" ]; then pass "$label: the port's receive counter kept counting ($RX_BEFORE -> $RX_AFTER)"
	else fail "$label: the receive counter started over or is unreadable ($RX_BEFORE -> $RX_AFTER)"; fi
}

# probe: the client pings pw 5 times while pw captures. Sets GOT (replies the
# client received) and SRC (the source addresses pw saw, space separated).
probe() {
	local q
	ip netns exec $T-pw timeout 4 tcpdump -i eth0 -n -l --immediate-mode "icmp[icmptype] == icmp-echo and dst host $PW" >"$RUNDIR/src.txt" 2>/dev/null & q=$!
	sleep 0.5
	GOT=$(innns $T-cli ping -q -i 0.2 -c 5 -W 1 $PW 2>/dev/null | grep -oE '[0-9]+ received' | grep -oE '^[0-9]+')
	GOT=${GOT:-0}
	sleep 0.3
	kill $q 2>/dev/null; wait $q 2>/dev/null
	SRC=$(grep -oE 'IP [0-9.]+ >' "$RUNDIR/src.txt" | awk '{print $2}' | sort -u | tr '\n' ' ' | sed 's/ $//')
}
# expect_nat <label> <replies wanted: 0 or 5> <source pw must see>
expect_nat() {
	probe
	if [ "$GOT" -eq "$2" ] && [ "$SRC" = "$3" ]; then
		pass "$1: the client got $GOT of 5 replies and pw saw the source $SRC"
	else
		fail "$1: the client got $GOT of 5 replies (want $2) and pw saw the source '$SRC' (want $3)"
	fi
}
# reverse <label> <yes|no>: whether pw can open toward the external address.
reverse() {
	local n
	n=$(innns $T-pw ping -q -i 0.2 -c 3 -W 1 $EXT 2>/dev/null | grep -oE '[0-9]+ received' | grep -oE '^[0-9]+'); n=${n:-0}
	case "$2" in
	yes) [ "$n" -eq 3 ] && pass "$1: pw reaches the client at $EXT ($n of 3)" || fail "$1: pw does not reach $EXT ($n of 3)" ;;
	no)  [ "$n" -eq 0 ] && pass "$1: nothing answers at $EXT" || fail "$1: $EXT still answers ($n of 3)" ;;
	esac
}

section "baseline: no NAT rule, the client's own address reaches pw and is not answered"
expect_nat "no rule" 0 "$CLI"
reverse "no rule" no

section "the first NAT rule (static-nat, with the roles), by commit, under traffic"
live_commit first-static "$RUNDIR/static.conf"
expect_nat "static-nat" 5 "$EXT"
reverse "static-nat" yes

section "the last NAT rule removed, by commit"
live_commit last-static-gone "$RUNDIR/plain.conf"
expect_nat "no rule again" 0 "$CLI"
reverse "no rule again" no

section "the first rule is a masquerade: the commit builds the session store"
live_commit first-masq "$RUNDIR/masq.conf"
expect_nat "masquerade" 5 "$OUT"
expect_show "the router lists the masquerade sessions" "$SOCK" "$CLI" -- show nat sessions

section "a second rule beside the first, then the masquerade alone again"
live_commit static-beside "$RUNDIR/both.conf"
expect_nat "static-nat beside masquerade" 5 "$EXT"
reverse "static-nat beside masquerade" yes
live_commit static-gone "$RUNDIR/masq.conf"
expect_nat "masquerade alone" 5 "$OUT"
reverse "masquerade alone" no

section "the last rule removed with sessions in the store"
live_commit last-masq-gone "$RUNDIR/plain.conf"
expect_nat "no rule at the end" 0 "$CLI"

section "the first rule once more: the node comes back on a router that had it off"
live_commit first-again "$RUNDIR/both.conf"
expect_nat "static-nat again" 5 "$EXT"
reverse "static-nat again" yes

section "control: a real port added is a port restart, and the same probe sees it"
ip link add ${T}z type veth peer name ${T}zb; ip link set ${T}z up; ip link set ${T}zb up
_LINK+=("${T}z")
expect_ok "set the new port's driver" rc "$SOCK" set interfaces ${T}z driver afpacket
expect_ok "set the new port's address" rc "$SOCK" set interfaces ${T}z address 10.0.5.1/24
plan=$(rc "$SOCK" show diff 2>&1)
if echo "$plan" | grep -q "port restart: new port; all ports"; then pass "the plan says why and what it costs"
else fail "a new port is not planned as a port restart with its reason; the control needs another change: $plan"; fi
under_ping control "$TERACTL" -socket "$SOCK" commit -comment control-493
[ "$CMD_RC" -eq 0 ] && pass "control: commit accepted" || fail "control: commit failed: $(cat "$RUNDIR/cmd-control.txt")"
if [ "$RCVD" -lt "$SENT" ] || [ "$RX_AFTER" -lt "$RX_BEFORE" ]; then
	pass "the probe sees a real port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER)"
else
	fail "the probe did not see a port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER): the live checks above prove nothing"
fi
expect_eventually "the unrelated pair forwards again after the restart" 10 \
	ip netns exec $T-px ping -c1 -W1 $P4
expect_eventually "the NAT rules survive the restart (the client reaches pw)" 10 \
	ip netns exec $T-cli ping -c1 -W1 $PW
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
