#!/usr/bin/env bash
# 476 - a pod's route belongs to its port, not to the neighbor table.
#
# A pod-mode port installs the pod's /32 with the pod as its own next hop. Two
# things took that route away while the port was still attached:
#
#   1. A pod that sent nothing for ten seconds. The route has the shape of the
#      host route a glean installs for an unanswered destination, and the
#      neighbor tick reaps those. A server waiting for its first connection
#      became unreachable for good.
#   2. Detaching another port that had carried the same address. A pod address
#      that moved to a new port before the old port was detached lost its route
#      when the old port went.
#
#   pod-a 10.44.0.10 --podA[eph]-- teraplane --podB[eph]-- pod-b 10.44.0.11
#                                     \---podC[eph]-- pod-c 10.44.0.11 (phase 3)
#                       node: kernel 10.254.0.1 --e476h[cfg]-- 10.254.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e476
SOCK="$RUNDIR/$T.sock"
GW=169.254.1.1
PODA=10.44.0.10
PODB=10.44.0.11

section "Topology: a node interface and two pod-mode ports"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}h { driver afpacket; address 10.254.0.2/29; }
}
routing { table main { } }
EOF
ip link del ${T}h 2>/dev/null
ip link add ${T}hk type veth peer name ${T}h
ethtool -K ${T}hk tx off rx off >/dev/null 2>&1
ethtool -K ${T}h tx off rx off >/dev/null 2>&1
ip addr add 10.254.0.1/29 dev ${T}hk
ip link set ${T}hk up; ip link set ${T}h up
ip link set ${T}h arp off
ip route add 10.44.0.0/24 via 10.254.0.2 2>/dev/null
_LINK+=("${T}hk")

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

mkpod() { # <name> <rootif> <ip> : CNI-style pod wiring (ip/32, gw onlink)
	local ns="$T-$1" rootif="$2" ip="$3"
	nsadd "$ns"
	vlink "$rootif" "$ns" eth0
	ip link set "$rootif" arp off
	echo 0 >"/proc/sys/net/ipv4/conf/$rootif/forwarding" 2>/dev/null
	innns "$ns" ip addr add "$ip/32" dev eth0
	innns "$ns" ip route add $GW/32 dev eth0
	innns "$ns" ip route add default via $GW dev eth0 onlink
}
attach() { api "$SOCK" -s -X POST "http://teraplane/v1/ports/$1" -d "{\"podIP\":\"$2\",\"gateway\":\"$GW\"}" >/dev/null; }
# knows_gw <ns>: the pod has resolved the gateway, so it has sent ARP
knows_gw() { innns "$1" ip neigh show $GW 2>/dev/null | grep -q lladdr; }

mkpod a podA $PODA
mkpod b podB $PODB
attach podA $PODA
attach podB $PODB

section "phase 1: a pod that says nothing keeps its route"
expect_show "pod-b's /32 is installed at attach" "$SOCK" "10\.44\.0\.11/32" -- show routes
# Nobody sends IPv4 for 14 s: longer than the reaper waits for an answer.
sleep 14
expect_fail "control: pod-b sent no ARP during the wait" knows_gw $T-b
expect_show "pod-b's /32 is still installed after 14 s of silence" "$SOCK" "10\.44\.0\.11/32" -- show routes
expect_ping "pod-a reaches the silent pod-b" $T-a $PODB
expect_ok "the node reaches pod-b" ping -c2 -i0.2 -W2 -I 10.254.0.1 $PODB

section "phase 2: an address nobody answers for is still reaped"
# The reaper's own job, so the fix did not simply switch it off. 10.254.0.5 is
# on the node's connected /29 and does not exist.
innns $T-a ping -c1 -W1 10.254.0.5 >/dev/null 2>&1
expect_show "the unanswered address has a neighbor entry" "$SOCK" "10\.254\.0\.5 .*incomplete" -- show neighbors
sleep 13
expect_noshow "and has none 13 s later" "$SOCK" "10\.254\.0\.5 " -- show neighbors
expect_show "pod-b's /32 is untouched by the reap" "$SOCK" "10\.44\.0\.11/32" -- show routes

section "phase 3: an address that moves to a new port survives the old port's detach"
nsadd "$T-c"
vlink podC "$T-c" eth0
ip link set podC arp off
innns "$T-c" ip addr add "$PODB/32" dev eth0
innns "$T-c" ip route add $GW/32 dev eth0
innns "$T-c" ip route add default via $GW dev eth0 onlink
attach podC $PODB
api "$SOCK" -s -X DELETE http://teraplane/v1/ports/podB >/dev/null
expect_show "the /32 is still installed after the old port went" "$SOCK" "10\.44\.0\.11/32" -- show routes
expect_ping "pod-a reaches the address on its new port" $T-a $PODB
expect_ok "the answer came from pod-c" knows_gw $T-c
api "$SOCK" -s -X DELETE http://teraplane/v1/ports/podC >/dev/null
expect_noshow "the /32 goes when its own port is detached" "$SOCK" "10\.44\.0\.11/32" -- show routes

finish
