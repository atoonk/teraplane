#!/usr/bin/env bash
# 354 - Kubernetes NetworkPolicy: the k8s-policy node (docs/DESIGN-K8S-NETPOL.md
# P1). Real teraplane in Kubernetes mode, pod-mode ephemeral ports, programs pushed
# through the PUT /v1/ports/{name}/policy seam. Proves on the wire what the
# unit tests prove in-memory, most importantly the ESTABLISHED verdict: reply
# traffic of an allowed connection passes a deny-all it would otherwise hit
# (the semantic a stateless approximation cannot provide - UDP especially).
#
# Phases:
#   1. baseline: no policy -> pod-a <-> pod-b flows (default-allow)
#   2. ingress scoping: pod-b allows only pod-a tcp/8080 -> 8080 works,
#      other port and ICMP drop
#   3. established TCP: pod-a ingress deny-all; its outbound connection still
#      completes (backend replies pass the deny-all via conntrack); a fresh
#      connection INTO pod-a drops
#   4. established UDP: same one-way allow, UDP request out / reply in
#   5. host-gateway allowance: deny-all pod still accepts node-sourced
#      traffic (the kubelet-probe guarantee), reply passes its egress deny-all
#   6. clear: DELETE policy -> default-allow again
#
#   pod-a 10.44.0.10 --podA[eph]-- teraplane --podB[eph]-- pod-b 10.44.0.11
#                       hostgw: kernel 10.254.0.1 --e354h[cfg]-- 10.254.0.2
source "$(dirname "$0")/../lib/common.sh"
T=e354
SOCK="$RUNDIR/$T.sock"
GW=169.254.1.1
PODA=10.44.0.10
PODB=10.44.0.11

section "Topology: host-gateway config iface + two pod-mode ephemeral ports"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}h { driver afpacket; address 10.254.0.2/30; }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.254.0.1; } } }
EOF
# host-gateway veth: kernel side stays in the root ns (the "node")
ip link del ${T}h 2>/dev/null
ip link add ${T}hk type veth peer name ${T}h
ethtool -K ${T}hk tx off rx off >/dev/null 2>&1
ethtool -K ${T}h tx off rx off >/dev/null 2>&1
ip addr add 10.254.0.1/30 dev ${T}hk
ip link set ${T}hk up; ip link set ${T}h up
ip link set ${T}h arp off
ip route add 10.44.0.0/24 via 10.254.0.2 2>/dev/null
_LINK+=("${T}hk")

# Kubernetes mode: a non-empty kubeconfig path turns the k8s-policy node on
# (the watch itself failing to connect is non-fatal and irrelevant here).
TERAPLANE_KUBECONFIG=/dev/null start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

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
mkpod a podA $PODA
mkpod b podB $PODB
api "$SOCK" -s -X POST http://teraplane/v1/ports/podA -d "{\"podIP\":\"$PODA\",\"gateway\":\"$GW\"}" >/dev/null
api "$SOCK" -s -X POST http://teraplane/v1/ports/podB -d "{\"podIP\":\"$PODB\",\"gateway\":\"$GW\"}" >/dev/null

# nc here is nc-traditional (v1.10): listener needs -p, -q closes after EOF.
# tcp_ok <ns> <dst> <port>: complete one request/response over TCP
tcp_ok() { innns "$1" bash -c "echo hi | timeout 3 nc -q 1 $2 $3" 2>/dev/null | grep -q pong; }
# udp_ok <ns> <dst> <port>: send a datagram, require the echoed reply back
udp_ok() { innns "$1" bash -c "echo ping | timeout 3 nc -u -q 2 $2 $3" 2>/dev/null | grep -q pong; }
# serve <ns> <extra-flags> <port>: one-shot responder in the pod
serve() { innns "$1" bash -c "echo pong | timeout 10 nc $2 -l -p $3 -q 1 >/dev/null 2>&1" & sleep 0.4; }

section "phase 1: default-allow baseline (no policy anywhere)"
expect_ping "pod-a -> pod-b ping" $T-a $PODB
expect_ping "pod-b -> pod-a ping" $T-b $PODA
serve $T-b "" 8080
expect_ok "pod-a -> pod-b tcp/8080" tcp_ok $T-a $PODB 8080
expect_ok "node (hostgw) -> pod-b ping" ping -c 2 -W 2 -I 10.254.0.1 $PODB
serve $T-b "" 8081
expect_ok "node -> pod-b tcp (hostgw path, no policy)" \
	bash -c "echo hi | timeout 3 nc -q 1 -s 10.254.0.1 $PODB 8081 2>/dev/null | grep -q pong"

section "phase 2: pod-b ingress allows ONLY pod-a tcp/8080"
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podB/policy -d "{
  \"hasIngress\": true,
  \"ingress\": [ {\"peer\":\"$PODA/32\",\"proto\":6,\"portLo\":8080,\"portHi\":8080} ]
}" >/dev/null
serve $T-b "" 8080
expect_ok "allowed tuple (tcp/8080) works" tcp_ok $T-a $PODB 8080
serve $T-b "" 9090
expect_fail "other port (tcp/9090) blocked" tcp_ok $T-a $PODB 9090
expect_noping "ICMP blocked by tcp-only program" $T-a $PODB

section "phase 3: established TCP through a deny-all (THE conntrack semantic)"
# pod-a: ingress deny-all. Its OUTBOUND connection to pod-b must still work,
# because pod-b's replies arrive as established - nothing else allows them.
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podA/policy -d '{"hasIngress": true}' >/dev/null
serve $T-b "" 8080
expect_ok "pod-a outbound tcp completes (replies pass deny-all)" tcp_ok $T-a $PODB 8080
# but a FRESH connection INTO pod-a is denied
serve $T-a "" 7000
expect_fail "fresh connection into deny-all pod-a blocked" tcp_ok $T-b $PODA 7000

section "phase 4: established UDP (the case stateless approximations fail)"
api "$SOCK" -s -X PUT http://teraplane/v1/ports/podB/policy -d "{
  \"hasIngress\": true,
  \"ingress\": [ {\"peer\":\"$PODA/32\",\"proto\":17,\"portLo\":5300,\"portHi\":5300} ]
}" >/dev/null
serve $T-b -u 5300
expect_ok "UDP request out + echoed reply back through deny-all" udp_ok $T-a $PODB 5300


section "DIAGNOSTIC: state at the point UDP established should have worked"
echo "--- policy sessions ---"
api "$SOCK" -s http://teraplane/v1/state/policy/sessions 2>/dev/null | head -40
echo "--- counters (drop reasons) ---"
rc "$SOCK" show counters 2>&1 | head -20
echo "--- what does nc ACTUALLY return? (raw, not piped to grep) ---"
serve $T-b -u 5300
raw=$(innns $T-a bash -c "echo ping | timeout 3 nc -u -q 2 $PODB 5300" 2>&1)
echo "nc stdout/stderr: [$raw]  (exit was $?)"
echo "--- and with -w instead of -q ---"
serve $T-b -u 5300
raw2=$(innns $T-a bash -c "echo ping | timeout 4 nc -u -w 3 $PODB 5300" 2>&1)
echo "nc -w stdout: [$raw2]"
echo "--- server side: does the listener even see the request? ---"
innns $T-b bash -c "timeout 4 nc -u -l -p 5301 > /tmp/srv.txt 2>&1" &
sleep 0.4
innns $T-a bash -c "echo probe | timeout 2 nc -u -q 1 $PODB 5301" >/dev/null 2>&1
sleep 2
echo "listener received: [$(cat /tmp/srv.txt 2>/dev/null)]"
echo "--- retry the UDP exchange with tcpdump on both pod links ---"
ip netns exec ${T}-a timeout 6 tcpdump -enni eth0 -c 20 udp > "$RUNDIR/pa.txt" 2>&1 &
ip netns exec ${T}-b timeout 6 tcpdump -nni eth0 -c 20 udp > "$RUNDIR/pb.txt" 2>&1 &
sleep 1
serve $T-b -u 5300
udp_ok $T-a $PODB 5300 && echo "RETRY: pong received" || echo "RETRY: no pong"
sleep 5
echo "--- pod-a MAC / expected ---"
echo "pod-a eth0 MAC: $(ip netns exec ${T}-a cat /sys/class/net/eth0/address)"
echo "--- pod-a UDP error counters (did the kernel discard it?) ---"
ip netns exec ${T}-a netstat -su 2>/dev/null | grep -iE "no port|errors|receive" | head -6
echo "--- pod-a link with MACs ---"; cat "$RUNDIR/pa.txt"
echo "--- pod-b link (request in, reply out?) ---"; cat "$RUNDIR/pb.txt"
finish
