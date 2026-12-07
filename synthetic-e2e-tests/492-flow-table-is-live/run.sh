#!/usr/bin/env bash
# 492 - the flow table is built and taken away by commit, without a port restart.
#
# The flow table used to be built only when the router started. Turning flow
# tracking on or off, the first filter term that matches on `state`, and the
# first forwarding policy on a router with no table were each a port restart
# for that reason: every port closed and reopened. The table is now built by
# the commit that is the first to need one and handed to the workers in the
# same step as the program that reads it, and retired by the commit that
# removes the last need.
#
# The lab commits each of those under a 200 pps ping. Per commit it requires:
# the plan names no port restart, the ping loses nothing, the port's receive
# counter did not start over, and the new config does what it says:
#
#   - tracking on: `show flows` counts the flows that cross; off: no table.
#   - the first `state` terms, on a default-deny filter either side: a UDP
#     exchange px opens on port 9 is answered (the answer passes through
#     `state established` alone, so it proves the table the commit built is
#     the one the workers read), port 10 is not opened, and py cannot open
#     anything toward px. A table that is missing or not attached fails the
#     first; a filter that is not applied fails the other two.
#   - the first forwarding policy: traffic still crosses and the table exists.
#
# The ping is permitted without state in every filter here. A reply to a
# request that crossed before a stateful filter existed is not an established
# flow, so a ping judged by state could lose one packet at the commit and
# say nothing about the ports.
#
# Control, last: a port added IS a port restart, and the same probe must see
# it.
#
#   px 10.0.7.10, 2001:db8:7::10 --- x   teraplane   y --- py 10.0.6.10, 2001:db8:6::10
source "$(dirname "$0")/../lib/common.sh"
T=e492
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
X4=10.0.7.10; X6=2001:db8:7::10
P4=10.0.6.10; P6=2001:db8:6::10

section "Topology (two hosts either side of a router)"
nsadd $T-px; nsadd $T-py
vlink ${T}x $T-px eth0
innns $T-px ip addr add $X4/24 dev eth0; innns $T-px ip route add default via 10.0.7.1
innns $T-px ip -6 addr add $X6/64 dev eth0 nodad; innns $T-px ip -6 route add default via 2001:db8:7::1
vlink ${T}y $T-py eth0
innns $T-py ip addr add $P4/24 dev eth0; innns $T-py ip route add default via 10.0.6.1
innns $T-py ip -6 addr add $P6/64 dev eth0 nodad; innns $T-py ip -6 route add default via 2001:db8:6::1
for i in ${T}x ${T}y; do
	ip link set $i arp off 2>/dev/null
	sysctl -qw net.ipv4.conf.$i.forwarding=0 net.ipv4.conf.$i.rp_filter=1 net.ipv6.conf.$i.disable_ipv6=1 2>/dev/null
done

# mkconf <file> <system block body> <x attributes> <y attributes> <extra top-level blocks>
mkconf() {
	cat >"$1" <<EOF
system { hostname $T; $2 }
interfaces {
    ${T}x { driver afpacket; address 10.0.7.1/24; address 2001:db8:7::1/64; $3 }
    ${T}y { driver afpacket; address 10.0.6.1/24; address 2001:db8:6::1/64; $4 }
}
routing { table main { } }
$5
EOF
}
# The stateful pair. px may open UDP port 9 and nothing else; py may open
# nothing. ICMP and ICMPv6 pass without state: the ping that judges the ports
# and IPv6 neighbour discovery must not depend on the table.
STATEFUL="acl {
    filter fw {
        term known  { state established; action permit; }
        term open9  { protocol udp; destination-port 9; state new; action permit; }
        term icmp   { protocol icmp; action permit; }
        term icmp6  { protocol icmpv6; action permit; }
        default-action deny;
    }
    filter ret {
        term known  { state established; action permit; }
        term icmp   { protocol icmp; action permit; }
        term icmp6  { protocol icmpv6; action permit; }
        default-action deny;
    }
}"
POLICY="forwarding { policy lan { term all { forward fib; } } }"
mkconf "$RUNDIR/teraplane.conf" "" "" "" ""
mkconf "$RUNDIR/plain.conf"     "" "" "" ""
mkconf "$RUNDIR/tracked.conf"   "flows { enable; }" "" "" ""
mkconf "$RUNDIR/stateful.conf"  "" "ingress-acl fw;" "ingress-acl ret;" "$STATEFUL"
mkconf "$RUNDIR/policy.conf"    "" "forwarding-policy lan;" "" "$POLICY"

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
expect_eventually "px reaches py over IPv4" 10 ip netns exec $T-px ping -c1 -W1 $P4
expect_eventually "px reaches py over IPv6" 10 ip netns exec $T-px ping -6 -c1 -W1 $P6

# A UDP echo on ports 9 and 10, both families, in each host.
cat >"$RUNDIR/echo.py" <<'EOF'
import select, socket
socks = []
for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    for port in (9, 10):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        if fam == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind((addr, port))
        socks.append(s)
while True:
    for s in select.select(socks, [], [])[0]:
        data, peer = s.recvfrom(2048)
        s.sendto(data, peer)
EOF
# answered.py <dst> <port>: send 20 datagrams from one socket, print how many came back.
cat >"$RUNDIR/answered.py" <<'EOF'
import socket, sys, time
fam = socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.connect((sys.argv[1], int(sys.argv[2])))
s.settimeout(0.05)
got = 0
for i in range(20):
    try:
        s.send(b"x%d" % i)
    except OSError:
        pass   # an ICMP unreachable for an earlier datagram, reported on this send
    time.sleep(0.01)
end = time.time() + 0.8
while time.time() < end and got < 20:
    try:
        s.recv(2048); got += 1
    except socket.timeout:
        pass
    except OSError:
        pass
print(got)
EOF
innns $T-px python3 "$RUNDIR/echo.py" & _PIDS+=($!)
innns $T-py python3 "$RUNDIR/echo.py" & _PIDS+=($!)
sleep 0.5

# answered <from ns> <dst> <port>
answered() { innns $T-$1 python3 "$RUNDIR/answered.py" "$2" "$3" 2>/dev/null || echo -1; }
# expect_udp <label> <want px->py:9> <want px->py:10> <want py->px:9> : on both families.
expect_udp() {
	local label="$1" w9=$2 w10=$3 wr=$4 fam p x g9 g10 gr
	for fam in 4 6; do
		p=$P4; x=$X4; [ "$fam" = 6 ] && { p=$P6; x=$X6; }
		g9=$(answered px $p 9); g10=$(answered px $p 10); gr=$(answered py $x 9)
		if [ "$g9" = "$w9" ] && [ "$g10" = "$w10" ] && [ "$gr" = "$wr" ]; then
			pass "$label, IPv$fam: px to port 9 answered $g9 of 20, to port 10 $g10 of 20, py to px $gr of 20"
		else
			fail "$label, IPv$fam: px to port 9 answered $g9 of 20 (want $w9), to port 10 $g10 (want $w10), py to px $gr (want $wr)"
		fi
	done
}
# table <on|off> <label>: whether the router holds a flow table.
table() {
	local out; out=$(rc "$SOCK" show flows 2>&1)
	case "$1" in
	on)  echo "$out" | grep -q "^flows: .* capacity" && pass "$2: the router has a flow table" || fail "$2: no flow table: $out" ;;
	off) echo "$out" | grep -q "not enabled" && pass "$2: the router has no flow table" || fail "$2: a flow table is still there: $out" ;;
	esac
}
udp_flows() { rc "$SOCK" show flows 2>/dev/null | sed -n 's/^flows: .* \([0-9][0-9]*\) udp,.*/\1/p'; }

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

# live_commit <label> <config file> <what the plan must name>: load the file,
# commit it under the ping, and require that the traffic did not notice.
live_commit() {
	local label="$1" file="$2" want="$3" plan
	rc "$SOCK" config load "$file" >/dev/null 2>&1 || { fail "$label: config load failed"; return; }
	plan=$(rc "$SOCK" show diff 2>&1)
	if echo "$plan" | grep -q "$want"; then pass "$label: the plan has the change ($want)"
	else fail "$label: no '$want' in the plan: $plan"; fi
	if echo "$plan" | grep -q "port restart"; then fail "$label: planned as a port restart: $plan"
	else pass "$label: the plan names no port restart"; fi
	under_ping "$label" "$TERACTL" -socket "$SOCK" commit -comment "$label-492"
	[ "$CMD_RC" -eq 0 ] && pass "$label: commit accepted" || fail "$label: commit failed: $(cat "$RUNDIR/cmd-$label.txt")"
	if [ "$SENT" -ge 1000 ] && [ "$RCVD" -eq "$SENT" ]; then pass "$label: no ping lost ($RCVD of $SENT)"
	else fail "$label: pings lost ($RCVD of $SENT)"; fi
	if [ "$RX_BEFORE" -ge 400 ] && [ "$RX_AFTER" -gt "$RX_BEFORE" ]; then pass "$label: the port's receive counter kept counting ($RX_BEFORE -> $RX_AFTER)"
	else fail "$label: the receive counter started over or is unreadable ($RX_BEFORE -> $RX_AFTER)"; fi
}

section "baseline: no filter, no flow table, everything is answered"
table off "at start"
expect_udp "no filter" 20 20 20

section "flow tracking on, by commit, under traffic"
live_commit tracking-on "$RUNDIR/tracked.conf" "system flows"
table on "tracking on"
expect_udp "tracking on" 20 20 20
N=$(udp_flows)
[ "${N:-0}" -ge 6 ] && pass "the table counts the UDP flows that just crossed ($N)" || fail "the table holds ${N:-no} UDP flows after six exchanges: $(rc "$SOCK" show flows 2>&1 | head -3)"

section "flow tracking off: the table is taken away"
live_commit tracking-off "$RUNDIR/plain.conf" "system flows"
table off "tracking off"
expect_udp "tracking off" 20 20 20

section "the first state terms, on a router with no flow table"
live_commit first-state "$RUNDIR/stateful.conf" "acl"
table on "first state term"
expect_udp "default-deny with state" 20 0 0
if rc "$SOCK" show flows 2>&1 | grep -qE "REFUSED|UNTRACKED"; then fail "the new table refused flows: $(rc "$SOCK" show flows 2>&1 | head -5)"; else pass "the new table refused no flow"; fi

section "the last state term removed: the table goes with it"
live_commit last-state "$RUNDIR/plain.conf" "acl"
table off "last state term removed"
expect_udp "no filter again" 20 20 20

section "the state terms a second time: a new table, built by commit again"
live_commit second-state "$RUNDIR/stateful.conf" "acl"
table on "state terms again"
expect_udp "default-deny with state, again" 20 0 0
live_commit second-state-off "$RUNDIR/plain.conf" "acl"
table off "state terms removed again"

section "the first forwarding policy, on a router with no flow table"
live_commit first-policy "$RUNDIR/policy.conf" "forwarding"
table on "first forwarding policy"
expect_udp "policy that forwards by the FIB" 20 20 20
live_commit last-policy "$RUNDIR/plain.conf" "forwarding"
table off "last forwarding policy removed"
expect_udp "no policy again" 20 20 20

section "control: a real port added is a port restart, and the same probe sees it"
ip link add ${T}z type veth peer name ${T}zb; ip link set ${T}z up; ip link set ${T}zb up
_LINK+=("${T}z")
expect_ok "set the new port's driver" rc "$SOCK" set interfaces ${T}z driver afpacket
expect_ok "set the new port's address" rc "$SOCK" set interfaces ${T}z address 10.0.9.1/24
plan=$(rc "$SOCK" show diff 2>&1)
if echo "$plan" | grep -q "port restart"; then pass "the plan names a port restart"
else fail "a new port is not planned as a port restart; the control needs another change: $plan"; fi
under_ping control "$TERACTL" -socket "$SOCK" commit -comment control-492
[ "$CMD_RC" -eq 0 ] && pass "control: commit accepted" || fail "control: commit failed: $(cat "$RUNDIR/cmd-control.txt")"
if [ "$RCVD" -lt "$SENT" ] || [ "$RX_AFTER" -lt "$RX_BEFORE" ]; then
	pass "the probe sees a real port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER)"
else
	fail "the probe did not see a port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER): the live checks above prove nothing"
fi
expect_eventually "px reaches py again after the restart" 10 ip netns exec $T-px ping -c1 -W1 $P4
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
