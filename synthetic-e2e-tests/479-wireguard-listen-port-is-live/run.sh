#!/usr/bin/env bash
# 479 - changing a WireGuard interface's listen port restarts that interface's
# node, not the router's ports.
#
# The key and the listen port/address are construction-time state of one
# WireGuard node. A change to them was planned as a port replace, and a port
# replace rebuilds the whole runner: every NIC closes to move one UDP listener.
# Now the plan is a wireguard change that says the node restarts, and only the
# node does: its peers handshake again, everything else keeps forwarding.
#
# The lab moves the listen port by commit while a 200 pps ping runs between two
# ports that have nothing to do with the tunnel. It requires: the plan names no
# port restart and says the node restarts, the ping loses nothing, the
# unrelated port's receive counter did not start over, and the tunnel comes
# back on the new port (and only there).
#
# Control, last: a real port added by commit IS a port restart and the same
# probe must see it.
#
#   peer (kernel wg) 192.0.2.2 --- u   teraplane wg0   x --- px 10.0.7.10
#                                                  y --- py 10.0.6.10
source "$(dirname "$0")/../lib/common.sh"
T=e479
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }
ip link add ${T}probe type wireguard 2>/dev/null || { echo "SKIP: kernel wireguard unavailable"; exit "$E2E_SKIP"; }
ip link del ${T}probe

ROUTER_PRIV=$(wg genkey); ROUTER_PUB=$(echo "$ROUTER_PRIV" | wg pubkey)
P1_PRIV=$(wg genkey); P1_PUB=$(echo "$P1_PRIV" | wg pubkey)

section "Topology (one kernel peer, and an unrelated port pair)"
nsadd $T-p; nsadd $T-px; nsadd $T-py; nsadd $T-ps
vlink ${T}u $T-p u0
innns $T-p ip addr add 192.0.2.2/24 dev u0
vlink ${T}x $T-px eth0; vlink ${T}y $T-py eth0; vlink ${T}s $T-ps eth0
innns $T-px ip addr add 10.0.7.10/24 dev eth0; innns $T-px ip route add default via 10.0.7.1
innns $T-py ip addr add 10.0.6.10/24 dev eth0; innns $T-py ip route add default via 10.0.6.1
innns $T-ps ip addr add 10.0.5.10/24 dev eth0; innns $T-ps ip route add default via 10.0.5.1

conf() { # <listen port> <spare port: yes|no>
	local spare=""
	[ "$2" = yes ] && spare="${T}s { driver afpacket; address 10.0.5.1/24; }"
	cat >"$RUNDIR/wg.conf" <<EOF
system { hostname ${T}-r; }
interfaces {
    ${T}u { driver afpacket; address 192.0.2.1/24; }
    ${T}x { driver afpacket; address 10.0.7.1/24; }
    ${T}y { driver afpacket; address 10.0.6.1/24; }
    $spare
    wg0 {
        driver wireguard;
        wireguard {
            private-key $ROUTER_PRIV;
            listen-port $1;
            listen-address 192.0.2.1;
            peer p1 { public-key $P1_PUB; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
EOF
}
conf 51820 no
start_teraplane "$RUNDIR/wg.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
echo "$P1_PRIV" >"$RUNDIR/p1.key"; chmod 600 "$RUNDIR/p1.key"
innns $T-p ip link add wgk1 type wireguard
innns $T-p wg set wgk1 private-key "$RUNDIR/p1.key" listen-port 51821 \
	peer "$ROUTER_PUB" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.1/32
innns $T-p ip addr add 10.9.0.2/32 dev wgk1
innns $T-p ip link set wgk1 up
innns $T-p ip route add 10.9.0.1/32 dev wgk1
tping() { ip netns exec $T-p ping -c1 -W1 -I 10.9.0.2 10.9.0.1; }
expect_eventually "the peer reaches the router through the tunnel" 10 tping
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

section "Move the listen port by commit, under traffic on the unrelated pair"
conf 51830 no
rc "$SOCK" config load "$RUNDIR/wg.conf" >/dev/null 2>&1
plan=$(rc "$SOCK" show diff 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
if echo "$plan" | grep -q "wireguard wg0" && echo "$plan" | grep -q "listen-port 51830" && echo "$plan" | grep -q "node restarts"; then
	pass "the plan names the interface, the new port and the node restart"
else fail "the plan does not say what happens: $plan"; fi
if echo "$plan" | grep -qi "port restart"; then fail "planned as a port restart: $plan"
else pass "the plan names no port restart"; fi
if grep -qF "$ROUTER_PRIV" <<<"$plan"; then fail "the plan prints the private key"; else pass "the plan prints no key"; fi
under_ping move "$TERACTL" -socket "$SOCK" commit -comment "move-479"
[ "$CMD_RC" -eq 0 ] && pass "commit accepted" || fail "commit failed: $(cat "$RUNDIR/cmd-move.txt")"
if [ "$SENT" -ge 1000 ] && [ "$RCVD" -eq "$SENT" ]; then pass "no ping lost on the unrelated pair ($RCVD of $SENT)"
else fail "the unrelated pair lost pings ($RCVD of $SENT)"; fi
if [ "$RX_BEFORE" -ge 400 ] && [ "$RX_AFTER" -gt "$RX_BEFORE" ]; then pass "the port's receive counter kept counting ($RX_BEFORE -> $RX_AFTER)"
else fail "the receive counter started over or is unreadable ($RX_BEFORE -> $RX_AFTER)"; fi

section "The node listens on the new port, and only there"
expect_show "the state shows the new listen port" "$SOCK" "51830" -- show wireguard
# The peer still points at the old port: nothing answers there.
if ip netns exec $T-p ping -c2 -i0.3 -W1 -I 10.9.0.2 10.9.0.1 >/dev/null 2>&1; then
	fail "the tunnel still answers on the old port 51820"
else pass "the old port 51820 no longer answers"; fi
innns $T-p wg set wgk1 peer "$ROUTER_PUB" endpoint 192.0.2.1:51830
CAP="$RUNDIR/u.pcap"; capture $T-p u0 "udp" "$CAP"
expect_eventually "the peer reaches the router on the new port" 15 tping
stop_capture
pcap_has   "the router answers from port 51830" "$CAP" "192\.0\.2\.1\.51830 > 192\.0\.2\.2\.51821"
pcap_lacks "nothing leaves from the old port"   "$CAP" "192\.0\.2\.1\.51820 >"

section "control: a real port is a port restart, and the same probe sees it"
conf 51830 yes
rc "$SOCK" config load "$RUNDIR/wg.conf" >/dev/null 2>&1
plan=$(rc "$SOCK" show diff 2>&1)
if echo "$plan" | grep -q "port restart: new port"; then pass "the plan says why"
else fail "the plan does not carry the reason: $plan"; fi
under_ping control "$TERACTL" -socket "$SOCK" commit -comment control-479
[ "$CMD_RC" -eq 0 ] && pass "control: commit accepted" || fail "control: commit failed: $(cat "$RUNDIR/cmd-control.txt")"
if [ "$RCVD" -lt "$SENT" ] || [ "$RX_AFTER" -lt "$RX_BEFORE" ]; then
	pass "the probe sees a real port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER)"
else
	fail "the probe did not see a port restart ($RCVD of $SENT pings, counter $RX_BEFORE -> $RX_AFTER): the live checks above prove nothing"
fi
expect_eventually "the unrelated pair forwards again after the restart" 10 \
	ip netns exec $T-px ping -c1 -W1 10.0.6.10
expect_eventually "the tunnel works again after the restart" 20 tping

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
