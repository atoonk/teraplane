#!/usr/bin/env bash
# 537 - The DHCP server is not on the link: a relay stands between.
#
#   LAN host 10.0.1.10 -- e537l 10.0.1.1/24 [Teraplane] e537w (dhcp) -- eth0 192.0.2.1/24 [relay] eth1 198.51.100.1/24 -- 198.51.100.10 [server]
#                                                                                         [relay] eth2 203.0.113.1/24  -- 203.0.113.10  [other]
#
# The relay is a namespace that routes, with dnsmasq as the relay agent on
# eth0. The server is dnsmasq in a namespace of its own, serving 192.0.2.50 to
# .60 for the relay's network. So the server the lease names is two hops away,
# and nothing the client sends as a broadcast frame reaches it except through
# the relay agent.
#
# What it holds Teraplane to:
#   - the lease comes through the relay, and names the server, 198.51.100.10;
#   - the renewal at T1 is a unicast frame to the router's MAC, routed to the
#     server, and the server acks it at T1. As a broadcast frame with a unicast
#     address the relay's kernel does not forward it, and the lease is renewed
#     only at T2, by broadcast, through the relay agent;
#   - a packet from UDP port 67 to port 68 that is not an answer to this
#     client is forwarded like any other: one from behind the relay reaches a
#     host on the LAN;
#   - `delete dhcp` by commit, and stopped with SIGTERM: the DHCPRELEASE
#     reaches the server, through the relay, both times.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/dhcp.sh"
[ -x /usr/sbin/dnsmasq ] || { echo "SKIP: dnsmasq is not installed"; exit $E2E_SKIP; }
T=e537
SOCK="$RUNDIR/$T.sock"
DSRV=198.51.100.10

section "Topology"
lan_up $T-h ${T}l
nsadd $T-p; nsadd $T-s; nsadd $T-o
vlink ${T}w $T-p eth0
ip -n $T-p addr add $DHCP_GW/24 dev eth0
ip -n $T-p link add eth1 type veth peer name eth0 netns $T-s
ip -n $T-p link add eth2 type veth peer name eth0 netns $T-o
for d in eth1 eth2; do ip -n $T-p link set $d up; done
ip -n $T-p addr add 198.51.100.1/24 dev eth1
ip -n $T-p addr add 203.0.113.1/24 dev eth2
ip netns exec $T-p sysctl -qw net.ipv4.ip_forward=1
ip -n $T-s link set eth0 up
ip -n $T-s addr add $DSRV/24 dev eth0
ip -n $T-s route add default via 198.51.100.1
ip -n $T-o link set eth0 up
ip -n $T-o addr add 203.0.113.10/24 dev eth0
ip -n $T-o route add default via 203.0.113.1

DNSMASQ_LOG="$RUNDIR/dnsmasq.log"; : >"$DNSMASQ_LOG"
ip netns exec $T-s /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
	--interface=eth0 --bind-interfaces --dhcp-authoritative \
	--dhcp-range=$DHCP_LOW,$DHCP_HIGH,255.255.255.0,2m --dhcp-option=option:router,$DHCP_GW \
	--dhcp-leasefile="$RUNDIR/dnsmasq.leases" --pid-file="$RUNDIR/dnsmasq.pid" \
	--log-dhcp --log-facility="$DNSMASQ_LOG" >"$RUNDIR/dnsmasq.out" 2>&1 &
_PIDS+=("$!")
ip netns exec $T-p /usr/sbin/dnsmasq --keep-in-foreground --conf-file=/dev/null --port=0 --user=root \
	--interface=eth0 --bind-interfaces --dhcp-relay=$DHCP_GW,$DSRV \
	--pid-file="$RUNDIR/relay.pid" --log-dhcp --log-facility="$RUNDIR/relay.log" >"$RUNDIR/relay.out" 2>&1 &
_PIDS+=("$!")
wait_for 5 grep -q "DHCP, IP range" "$DNSMASQ_LOG" || { fail "the server did not start: $(tail -3 "$RUNDIR/dnsmasq.out" "$DNSMASQ_LOG")"; finish; exit 1; }
wait_for 5 grep -q "DHCP relay" "$RUNDIR/relay.log" || { fail "the relay did not start: $(tail -3 "$RUNDIR/relay.out" "$RUNDIR/relay.log")"; finish; exit 1; }

cat >"$RUNDIR/teraplane.conf" <<EOF2
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.1.1/24; }
    ${T}w { driver afpacket; dhcp; }
}
routing {
    table main {
    }
}
EOF2
capture $T-p eth0 "udp port 67 or udp port 68" "$RUNDIR/wire.pcap"; CAP=$_CAP_PID
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
C=${T}w

section "the lease, through the relay"
expect_eventually "$C is bound" 30 dhcp_is "$SOCK" $C bound
secs=$(date +%s)
addr=$(dhcp_field "$SOCK" $C address); a=${addr%/*}
case "$addr" in
192.0.2.5[0-9]/24 | 192.0.2.60/24) pass "its address, $addr, is of the range the server keeps for the relay's network" ;;
*) fail "its address is [$addr], want 192.0.2.50 to .60/24" ;;
esac
[ "$(dhcp_field "$SOCK" $C server)" = $DSRV ] && pass "its server is $DSRV, two hops away" || fail "its server is [$(dhcp_field "$SOCK" $C server)], want $DSRV"
[ "$(dhcp_field "$SOCK" $C router)" = $DHCP_GW ] && pass "its router is $DHCP_GW" || fail "its router is [$(dhcp_field "$SOCK" $C router)]"
ip -n $T-p route replace 10.0.1.0/24 via "$a"
expect_ping "the LAN host reaches the server by the default route" $T-h $DSRV
PMAC=$(ip -n $T-p -br link show eth0 | awk '{print $3}')

section "a packet from port 67 to port 68 that is not this client's is forwarded"
ip netns exec $T-h python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.0.1.10", 68)); s.settimeout(8)
try:
    d, src = s.recvfrom(2048)
    open(sys.argv[1], "w").write("%s %d %s\n" % (src[0], src[1], d.decode()))
except socket.timeout:
    open(sys.argv[1], "w").write("nothing\n")' "$RUNDIR/transit.out" &
TPID=$!; _PIDS+=("$TPID")
wait_for 5 bash -c "ip netns exec $T-h ss -lun | grep -q ':68 '"
ip netns exec $T-o python3 -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("203.0.113.10", 67))
for i in range(5):
    s.sendto(b"transit", ("10.0.1.10", 68)); time.sleep(0.3)'
wait "$TPID" 2>/dev/null
[ "$(cat "$RUNDIR/transit.out")" = "203.0.113.10 67 transit" ] && pass "the LAN host got it: $(cat "$RUNDIR/transit.out")" || fail "the LAN host got [$(cat "$RUNDIR/transit.out")], want the packet from 203.0.113.10 port 67"
expect_ok "ping the same way works (the path is there)" _ping $T-o "" $LANH

section "the renewal at T1 (60 s into a 2 minute lease)"
n=$(acks)
wait_for 115 more_acks "$n"
secs=$(($(date +%s) - secs))
[ "$(acks)" -gt "$n" ] && pass "the server acked a second request, $secs s after the first" || fail "no second DHCPACK in 115 s"
[ "$secs" -ge 50 ] && [ "$secs" -le 70 ] && pass "at T1: $secs s (want 50 to 70)" || fail "the renewal was acked $secs s after the lease, want 50 to 70 (T2 is at 105)"
sleep 0.5
dhcp_is "$SOCK" $C bound && [ "$(dhcp_field "$SOCK" $C address)" = "$addr" ] && pass "$C is still bound to $addr" || fail "after the renewal: [$(dhcp_field "$SOCK" $C state)] [$(dhcp_field "$SOCK" $C address)]"
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
REN=$(tcpdump -e -n -r "$RUNDIR/wire.pcap" "src host $a and dst host $DSRV and udp dst port 67" 2>/dev/null)
info "renewals on the wire: $(sed 's/, ethertype.*: \([0-9.]* > [0-9.]*\).*/ \1/' <<<"$REN" | head -3 | paste -sd';' -)"
[ -n "$REN" ] && ! grep -qi "ff:ff:ff:ff:ff:ff" <<<"$REN" && grep -qi "> $PMAC" <<<"$REN" \
	&& pass "the renewal went to the router's MAC, $PMAC, as a unicast frame" \
	|| fail "the renewal from $a to $DSRV was not a unicast frame to $PMAC"

section "dhcp deleted by commit: the release reaches the server through the relay"
n=$(grep -c "DHCPRELEASE(" "$DNSMASQ_LOG")
expect_ok "delete interfaces $C dhcp; commit" set_commit "$SOCK" delete interfaces $C dhcp
expect_eventually "the server logged a DHCPRELEASE of $a" 5 bash -c "[ \$(grep -c 'DHCPRELEASE(.*) $a ' '$DNSMASQ_LOG') -gt 0 ] && [ \$(grep -c 'DHCPRELEASE(' '$DNSMASQ_LOG') -gt $n ]"
expect_ok "set interfaces $C dhcp; commit" set_commit "$SOCK" set interfaces $C dhcp
expect_eventually "$C is bound again" 30 dhcp_is "$SOCK" $C bound
a=$(dhcp_field "$SOCK" $C address); a=${a%/*}

section "stopped with SIGTERM: the release reaches the server"
PID=$LASTPID
kill -TERM "$PID" 2>/dev/null
wait_for 10 bash -c "! kill -0 $PID 2>/dev/null" && pass "teraplane exited" || fail "teraplane did not exit"
expect_eventually "the server logged a DHCPRELEASE of $a" 5 grep -q "DHCPRELEASE(.*) $a " "$DNSMASQ_LOG"
finish
