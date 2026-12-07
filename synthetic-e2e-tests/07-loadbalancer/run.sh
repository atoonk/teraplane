#!/usr/bin/env bash
# 07 — Maglev L4 load balancer in DNAT mode. A VIP fronts three HTTP backends on
# a bridged backend segment. Validates: reachability through the VIP, flow
# distribution across backends (per-backend counters), a drained (weight 0)
# backend receiving nothing, and the backend-sync API overriding the static set
# live. Each backend serves its own name so responses identify the chosen one.
#
#   client 10.1.0.10 ─ lbfe (VIP 198.51.100.100:80 dnat) teraplane lbbe ─ bridge ─ be1/be2/be3 (10.2.0.11-13)
source "$(dirname "$0")/../lib/common.sh"
T=e07
SOCK="$RUNDIR/$T.sock"
VIP=198.51.100.100

section "Topology (client + 3 bridged backends)"
nsadd $T-cli; nsadd $T-b1; nsadd $T-b2; nsadd $T-b3
vlink ${T}fe $T-cli eth0                      # client <-> teraplane front
# backend L2 segment: a root bridge joining teraplane's backend port to 3 backends
ip link del ${T}br 2>/dev/null; ip link add ${T}br type bridge; _LINK+=(${T}br)
ip link set ${T}br up
ip link add ${T}be type veth peer name ${T}bebr; _LINK+=(${T}be)
ip link set ${T}bebr master ${T}br up; ip link set ${T}be up
ethtool -K ${T}be tx off rx off >/dev/null 2>&1; ethtool -K ${T}bebr tx off rx off >/dev/null 2>&1
i=1
for ns in $T-b1 $T-b2 $T-b3; do
	vlink ${T}p$i $ns eth0
	ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.2.0.1$i/24 dev eth0
	innns $ns ip route add default via 10.2.0.1
	i=$((i+1))
done
innns $T-cli ip addr add 10.1.0.10/24 dev eth0
innns $T-cli ip route add $VIP/32 via 10.1.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}fe { driver afpacket; address 10.1.0.1/24; }
    ${T}be { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { } }
loadbalancer {
    vip web {
        address $VIP; protocol tcp; port 80; mode dnat;
        backend 10.2.0.11;
        backend 10.2.0.12;
        backend 10.2.0.13;
        backend 10.2.0.14 weight 0;
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
http_server $T-b1 10.2.0.11 80 "backend-1"
http_server $T-b2 10.2.0.12 80 "backend-2"
http_server $T-b3 10.2.0.13 80 "backend-3"
# warm teraplane's ARP to the client + backends
_ping $T-b1 "" 10.1.0.10 >/dev/null 2>&1

section "The VIP is reachable and answers from a backend"
expect_http "client -> VIP:80 gets a backend response" $T-cli "http://$VIP/"

section "Flow distribution across the three active backends"
seen=""
for n in $(seq 1 30); do
	r=$(innns $T-cli curl -s -m2 "http://$VIP/" 2>/dev/null)
	case "$r" in backend-*) seen="$seen $r";; esac
done
distinct=$(echo $seen | tr ' ' '\n' | sort -u | grep -c backend)
[ "${distinct:-0}" -ge 2 ] && pass "requests spread across >=2 backends (saw $distinct distinct)" || fail "no distribution: distinct=$distinct ($seen)"
expect_show "show loadbalancer: backend 10.2.0.11 took traffic" "$SOCK" "10.2.0.11 .* [1-9]" -- show loadbalancer
expect_show "show loadbalancer: backend 10.2.0.13 took traffic" "$SOCK" "10.2.0.13 .* [1-9]" -- show loadbalancer

section "Drained backend (weight 0) receives no traffic"
expect_show "10.2.0.14 shows as drained"          "$SOCK" "10.2.0.14 *0 .drained." -- show loadbalancer
if rc "$SOCK" -json show loadbalancer 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin)
vips=d.get('vips',d.get('VIPs',[]))
ok=True
for v in vips:
    for b in v.get('backends',v.get('Backends',[])):
        if b.get('address',b.get('Address'))=='10.2.0.14' and b.get('packets',b.get('Packets',0))!=0: ok=False
sys.exit(0 if ok else 1)" 2>/dev/null; then pass "drained backend 10.2.0.14 has 0 packets"; else fail "drained backend received traffic"; fi

section "Backend-sync API overrides the static set live"
api "$SOCK" -X PUT -H 'content-type: application/json' -d '{"ttlSeconds":0}' "http://x/v1/lb/agents/qa" >/dev/null 2>&1
api "$SOCK" -X POST -H 'content-type: application/json' \
	-d '{"backends":[{"address":"10.2.0.12","weight":1},{"address":"10.2.0.13","weight":1}]}' \
	"http://x/v1/lb/agents/qa/vips/web/backends:sync" >/dev/null 2>&1
sleep 0.5
expect_show "show loadbalancer agents lists the qa agent" "$SOCK" "qa" -- show loadbalancer agents
# after the sync, only .12 and .13 are active; drive traffic and confirm .11 is gone
seen2=""
for n in $(seq 1 20); do
	r=$(innns $T-cli curl -s -m2 "http://$VIP/" 2>/dev/null)
	case "$r" in backend-*) seen2="$seen2 $r";; esac
done
echo "$seen2" | grep -q "backend-1" && fail "backend-1 (10.2.0.11) still served after being synced out" || pass "backend-1 removed by the sync (no longer serves)"
echo "$seen2" | grep -qE "backend-[23]" && pass "the synced backend set (.12/.13) serves traffic" || fail "synced backends served nothing: $seen2"

section "Observability"
expect_show "show loadbalancer lists the web VIP" "$SOCK" "web|$VIP" -- show loadbalancer
if rc "$SOCK" -json show loadbalancer 2>/dev/null | python3 -c "import json,sys;json.load(sys.stdin)" 2>/dev/null; then pass "show loadbalancer -json is valid"; else fail "show loadbalancer -json invalid"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
