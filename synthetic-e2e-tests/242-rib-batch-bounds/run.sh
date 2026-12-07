#!/usr/bin/env bash
# 242 — RIB batch/body-size hardening. A large but valid :sync batch must install cleanly, and an
# oversized request body (past the 1 MB limit an untrusted agent could try to blow up memory with) must
# be rejected with a 4xx and NOT crash the daemon. This pins the resource bound on the external-input
# path so a hostile speaker cannot OOM the box with one giant push.
#
#   hostA 10.0.0.10 ─ e242a teraplane e242b ─ nextB 10.9.0.2 (owns 172.20.5.10)
source "$(dirname "$0")/../lib/common.sh"
T=e242
SOCK="$RUNDIR/$T.sock"
sync() { curl -s -o /dev/null -w '%{http_code}' --unix-socket "$SOCK" -X POST -H 'content-type: application/json' --data-binary @"$1" "http://x/v1/rib/sources/bgp/routes:sync"; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 172.20.5.10/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
    neighbor 10.9.0.2 $MB;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1

section "a large but valid batch (~2000 routes) installs cleanly"
python3 -c "
import json
rs=[{'table':'main','prefix':'172.%d.%d.0/24'%(16+i//256, i%256),'nextHop':'10.9.0.2'} for i in range(2000)]
rs.append({'table':'main','prefix':'172.20.5.0/24','nextHop':'10.9.0.2'})  # a reachable one to verify
open('$RUNDIR/big.json','w').write(json.dumps({'routes':rs}))
"
code=$(sync "$RUNDIR/big.json")
[ "$code" = 200 ] && pass "the ~2000-route :sync was accepted (200)" || fail "the large valid batch failed ($code)"
n=$(rc "$SOCK" rib sources 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="bgp"{print $3+0}')
info "routes installed: $n"
[ "$n" -ge 2000 ] && pass "the whole batch is tracked ($n routes)" || fail "not all routes installed ($n)"
expect_ping "traffic follows a route from the big batch (172.20.5.10)" $T-a 172.20.5.10

section "an oversized body (> 1 MB) is rejected, not crashed"
python3 -c "
import json
rs=[{'table':'main','prefix':'10.%d.%d.0/24'%(i//256%256, i%256),'nextHop':'10.9.0.2'} for i in range(40000)]
open('$RUNDIR/huge.json','w').write(json.dumps({'routes':rs}))
"
sz=$(wc -c < "$RUNDIR/huge.json"); info "oversized body: $sz bytes"
code=$(sync "$RUNDIR/huge.json")
[ "$code" != 200 ] && pass "the oversized body was rejected (HTTP $code), not accepted" || fail "an oversized body was accepted (no bound)"

section "the daemon is unharmed and still serving"
expect_show "the management API is responsive" "$SOCK" "generation" -- status
expect_ping "the earlier valid route still forwards" $T-a 172.20.5.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (a giant push crashed teraplane)"; else pass "panics counter is zero"; fi
finish
