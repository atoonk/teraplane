#!/usr/bin/env bash
# peer-scale.sh: does ONE Teraplane gateway multiply across N tailnet clients?
#
# The campaign's single-flow numbers are settled. The claim that actually sells a
# gateway is different: one box serves N clients at the rate stock tailscaled
# serves about one. That needs N real WireGuard peers, which cmd/tsswarm supplies
# without a machine per client.
#
# Topology, three boxes on one 10G VLAN (all addresses are this lab's):
#
#   ash-3  N tsnet clients ──ciphertext──┐
#          10.77.0.10 byte sink ◄──┐     │
#                                  │     ▼
#   ash-1  ┌─ tsctl macvlan 192.168.0.5   localcontrol (control + DERP + STUN)
#          └─ tsm0  macvlan 192.168.0.11  teraplane: ts0 + NAT, advertises 10.77.0.0/24
#                                  └──plaintext──► 10.77.0.10 (ash-3)
#
# Four rig facts that each cost an hour to learn, all of them invisible until
# something hangs:
#
#  1. THE CONTROL PLANE MUST NOT LIVE ON THE MACVLAN'S PARENT. A macvlan child
#     cannot talk to its parent interface, so with localcontrol on the parent's
#     address the daemon's neighbour entry for it sits "incomplete" forever, the
#     tailscale node cannot reach DERP or STUN, and handshakes arrive but are
#     never answered. Give the control plane its own macvlan (tsctl here).
#  2. THE FABRIC ONLY CARRIES 1500. The NICs are configured MTU 3000 and the
#     switch silently drops anything larger, so node registration (small) works
#     and the netmap response (large) black-holes: the node registers and then
#     waits forever. Set the lab interfaces to 1500.
#  3. tsswarm must disable tailscale's netns socket marking, or the same thing
#     happens for a different reason. It does; noted because it only shows up
#     across machines.
#  4. NEVER probe localcontrol with a bare `GET /`. testcontrol PANICS on an
#     unhandled path, so a reachability check kills the control plane. Use a TCP
#     connect.
#
# Usage:
#   ./peer-scale.sh up          bring up control plane + one gateway
#   ./peer-scale.sh sweep       run the client-count sweep
#   ./peer-scale.sh down
set -euo pipefail

REPO=$(cd "$(dirname "$0")/../.." && pwd)
RUN=${RUN:-/tmp/ps-rig}
PARENT=${PARENT:-vlan.2131}       # the lab VLAN interface
CTRL_ADDR=${CTRL_ADDR:-192.168.0.5}
CTRL_PORT=${CTRL_PORT:-34100}
DP_ADDR=${DP_ADDR:-192.168.0.11}  # the gateway's dataplane address
LAN_PFX=${LAN_PFX:-10.77.0.0/24}
LAN_HOST=${LAN_HOST:-10.77.0.10}  # where the byte sink listens, behind the gateway
LAN_NEXTHOP=${LAN_NEXTHOP:-192.168.0.3}
: "${CLIENT_SSH:?set CLIENT_SSH to the ssh command for the client host, such as: ssh root@client}"
NLIST=${NLIST:-"1 2 4 8 12 16 24"}
DUR=${DUR:-20}

CTRL_URL="http://$CTRL_ADDR:$CTRL_PORT"

up() {
	mkdir -p "$RUN"
	echo "== interfaces =="
	# One macvlan per daemon gives each its own MAC, so several gateways can share
	# one NIC without seeing each other's frames, and the kernel keeps the parent.
	for dev in tsctl tsm0; do
		ip link del "$dev" 2>/dev/null || true
		ip link add link "$PARENT" name "$dev" type macvlan mode bridge
		ip link set "$dev" mtu 1500
		ip link set "$dev" up
	done
	ip addr add "$CTRL_ADDR/24" dev tsctl
	ip link set "$PARENT" mtu 1500   # see rig fact 2

	echo "== control plane =="
	"$REPO/bin/localcontrol" -host "$CTRL_ADDR" -port "$CTRL_PORT" \
		>"$RUN/control.url" 2>"$RUN/control.err" &
	sleep 3
	echo "   $(cat "$RUN/control.url")"

	echo tskey-lab-only >"$RUN/authkey"; chmod 600 "$RUN/authkey"
	cat >"$RUN/d0.conf" <<EOF
system { hostname ps-rtr0; }
interfaces {
    tsm0 { driver afpacket; address $DP_ADDR/24; nat outside; }
    ts0 {
        driver tailscale;
        mtu 1280;
        tailscale {
            hostname ps-rtr0;
            auth-key-file $RUN/authkey;
            state-dir $RUN/d0-ts;
            login-server $CTRL_URL;
            advertise-routes [ $LAN_PFX ];
            port 42101;
            transport dataplane;
            transport-address $DP_ADDR;
        }
        nat inside;
    }
}
nat { masquerade tailnet-out { from 100.64.0.0/10; to $DP_ADDR; } }
routing { table main { route $LAN_PFX { next-hop $LAN_NEXTHOP; } } }
EOF
	rm -rf "$RUN/d0-ts" "$RUN/d0-state"
	"$REPO/bin/teraplane" -config "$RUN/d0.conf" -socket "$RUN/d0.sock" \
		-state-dir "$RUN/d0-state" -log-level info >"$RUN/d0.log" 2>&1 &
	for _ in $(seq 1 60); do [ -S "$RUN/d0.sock" ] && break; sleep 0.5; done
	[ -S "$RUN/d0.sock" ] || { echo "daemon did not start"; tail -5 "$RUN/d0.log"; exit 1; }

	for _ in $(seq 1 40); do
		"$REPO/bin/teractl" -socket "$RUN/d0.sock" show tailscale 2>/dev/null | grep -qi online && break
		sleep 1
	done
	curl -s "http://127.0.0.1:9911/approve?hostname=ps-rtr0&routes=$LAN_PFX"

	echo "== byte sink behind the gateway =="
	$CLIENT_SSH "ip addr add $LAN_HOST/24 dev $PARENT 2>/dev/null; ip link set $PARENT mtu 1500;
	             nohup /tmp/tsswarm serve -listen $LAN_HOST:9001 >/tmp/ps-sink.log 2>&1 & echo \$! >/tmp/sink.pid"
	sleep 2
	"$REPO/bin/teractl" -socket "$RUN/d0.sock" show tailscale | head -3
}

sweep() {
	for n in $NLIST; do
		$CLIENT_SSH "/tmp/tsswarm load -control $CTRL_URL -n $n -prefix s$n \
			-target $LAN_HOST:9001 -duration ${DUR}s" 2>/dev/null |
			awk -v n="$n" '/aggregate|per node/ {print "N="n"  "$0}'
		sleep 3
	done
}

down() {
	pkill -x teraplane 2>/dev/null || true
	pkill -x localcontrol 2>/dev/null || true
	$CLIENT_SSH 'kill $(cat /tmp/sink.pid) 2>/dev/null; pkill -x tsswarm' || true
	for dev in tsctl tsm0; do ip link del "$dev" 2>/dev/null || true; done
	echo "down"
}

case ${1:-} in
	up)    up ;;
	sweep) sweep ;;
	down)  down ;;
	*)     echo "usage: $0 up|sweep|down"; exit 2 ;;
esac
