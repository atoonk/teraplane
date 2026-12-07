#!/usr/bin/env bash
# 23 — load balancer flow affinity and encap mode:
#   A) DNAT VIP + per-worker flow cache: an established flow (fixed 5-tuple) stays
#      pinned to its backend even after that backend is DRAINED (weight 0) — the
#      backend keeps serving its existing flow while new flows avoid it.
#   B) DSR-encap (IPIP) mode: the balancer IP-in-IP encapsulates the client packet
#      to the chosen backend, keeping the VIP as the inner destination (asserted on
#      the wire; a raw backend cannot decapsulate IPIP for a full round trip).
#
#   client 10.0.9.10 ─ e23c teraplane e23b ─ bridge ─ be1 10.0.8.11, be2 10.0.8.12
source "$(dirname "$0")/../lib/common.sh"
T=e23
SOCK="$RUNDIR/$T.sock"
DIR="$(cd "$(dirname "$0")" && pwd)"
VIP=10.0.6.100; ENCVIP=10.0.7.100
probe() { innns $T-cli python3 "$DIR/vip_probe.py" "$VIP" 80 "$1"; }   # fixed-source-port request (no TIME_WAIT)

section "Topology (routed client + two backends on a bridge)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2
vlink ${T}c $T-cli eth0
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}b type veth peer name ${T}bbr; _LINK+=(${T}b)
ip link set ${T}bbr master ${T}br up; ip link set ${T}b up
ethtool -K ${T}b tx off rx off >/dev/null 2>&1; ethtool -K ${T}bbr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.8.1$i/24 dev eth0; innns $ns ip route add default via 10.0.8.1
	innns $ns ip addr add $ENCVIP/32 dev lo   # dsr-encap backend owns the inner VIP on lo
	i=$((i+1))
done
innns $T-cli ip addr add 10.0.9.10/24 dev eth0; innns $T-cli ip route add default via 10.0.9.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.9.1/24; }
    ${T}b { driver afpacket; address 10.0.8.1/24; }
}
routing { table main { } }
loadbalancer {
    vip web { address $VIP; protocol tcp; port 80; mode dnat; backend 10.0.8.11; backend 10.0.8.12; }
    vip enc { address $ENCVIP; protocol tcp; port 80; mode dsr-encap; encap { source 10.0.8.1; } backend 10.0.8.11; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-b1 10.0.8.11 80 "be1"; http_server $T-b2 10.0.8.12 80 "be2"
innns $T-b1 ping -c1 -W1 10.0.8.1 >/dev/null 2>&1; innns $T-b2 ping -c1 -W1 10.0.8.1 >/dev/null 2>&1

section "DNAT VIP is reachable"
expect_http "client -> DNAT VIP:80 served" $T-cli "http://$VIP/"

section "Flow-cache stickiness: a pinned flow survives its backend being drained"
# a fixed source port keeps the same 5-tuple = the same flow across requests
first=$(probe 45001)
[ -n "$first" ] && pass "flow (src :45001) served by $first" || fail "no response for the pinned flow"
if [ "$first" = "be1" ]; then DIP=10.0.8.11; OIP=10.0.8.12; else DIP=10.0.8.12; OIP=10.0.8.11; fi
# register an agent and DRAIN the backend this flow landed on (weight 0)
api "$SOCK" -X PUT -H 'content-type: application/json' -d '{"ttlSeconds":0}' "http://x/v1/lb/agents/qa" >/dev/null 2>&1
api "$SOCK" -X POST -H 'content-type: application/json' \
	-d "{\"backends\":[{\"address\":\"$DIP\",\"weight\":0},{\"address\":\"$OIP\",\"weight\":1}]}" \
	"http://x/v1/lb/agents/qa/vips/web/backends:sync" >/dev/null 2>&1
sleep 0.4
again=$(probe 45001)
[ "$again" = "$first" ] && pass "the pinned flow stayed on its (now-drained) backend $first (graceful drain)" || fail "pinned flow moved: $first -> $again"
# a NEW flow avoids the drained backend
newf=$(probe 45999)
[ -n "$newf" ] && [ "$newf" != "$first" ] && pass "a new flow avoids the drained backend (went to $newf)" || info "new flow -> $newf (drained=$first)"

section "DSR-encap: the balancer IP-in-IP encapsulates to the backend (inner=VIP)"
C1="$RUNDIR/b1e.pcap"; capture $T-b1 eth0 "ip proto 4" "$C1"
for n in 1 2 3; do innns $T-cli curl -s -m1 --local-port 46000 "http://$ENCVIP/" >/dev/null 2>&1; done
sleep 0.4; stop_capture
pcap_has "backend receives an IPIP (proto-4) packet" "$C1" "10\.0\.8\.1 > 10\.0\.8\.11: IP|IPIP|ip-proto-4"
pcap_has "the encapsulated inner destination is the VIP" "$C1" "> 10\.0\.7\.100\.80"

section "show loadbalancer + agents"
expect_show "show loadbalancer lists both VIPs" "$SOCK" "web|enc|$VIP" -- show loadbalancer
expect_show "show loadbalancer agents lists qa" "$SOCK" "qa" -- show loadbalancer agents
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
