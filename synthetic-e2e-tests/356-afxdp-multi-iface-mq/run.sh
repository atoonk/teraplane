#!/usr/bin/env bash
# 356 — multi-interface multi-queue AF_XDP: worker k owns queue k of EVERY
# interface. This is the topology the physical EVPN test needs (a 4-queue NIC
# underlay plus a 4-queue veth tenant port), reproduced on veths: one routed
# interface and one bridged one, both `queues 4`, four workers.
#
# What it pins, beyond "traffic flows":
#   - the placement is what the planner promised (show workers lists each
#     worker's queues on BOTH interfaces);
#   - NEITHER interface is narrowed -- the old fall-through path would have
#     quietly reduced a 4-queue NIC to 1 queue and dropped 3/4 of its RSS;
#   - flows spread across workers on the multi-queue side;
#   - the mixed-queue shape (4+1) BUILDS with the narrow interface's one
#     queue shared by the workers that own no queue there, and nothing is
#     narrowed to make it fit.
source "$(dirname "$0")/../lib/common.sh"
T=e356
SOCK="$RUNDIR/$T.sock"
Q=4

section "Topology: two 4-queue AF_XDP interfaces -- one routed, one bridged"
nsadd $T-r   # a routed host (the "underlay" side)
nsadd $T-t   # a tenant host (the bridged side)
ip link add ${T}u numrxqueues $Q numtxqueues $Q type veth peer name ${T}u-p 2>/dev/null; _LINK+=(${T}u)
ip link add ${T}t numrxqueues $Q numtxqueues $Q type veth peer name ${T}t-p 2>/dev/null; _LINK+=(${T}t)
ip link set ${T}u-p netns $T-r name eth0
ip link set ${T}t-p netns $T-t name eth0
for spec in "root ${T}u" "root ${T}t"; do set -- $spec; ethtool -K "$2" tx off rx off >/dev/null 2>&1; ip link set "$2" up; done
for ns in $T-r $T-t; do innns $ns ethtool -K eth0 tx off rx off >/dev/null 2>&1; innns $ns ip link set eth0 up; done
innns $T-r ip addr add 10.0.0.10/24 dev eth0; innns $T-r ip route add default via 10.0.0.1
# The tenant sits in a bridge domain with a BVI gateway, so traffic crosses
# BOTH interfaces: tenant -> bridge -> BVI -> route -> underlay.
innns $T-t ip addr add 10.1.0.10/24 dev eth0; innns $T-t ip route add default via 10.1.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}u { driver afxdp; generic; queues $Q; address 10.0.0.1/24; }
    ${T}t { driver afxdp; generic; queues $Q; bridge-domain tenant; }
    irb   { unit 1 { address 10.1.0.1/24; } }
}
bridge-domains { tenant { l3-interface irb.1; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start (two multi-queue afxdp interfaces)"; finish; exit 1; }

section "four workers, each owning queue k of BOTH interfaces"
workers_json() { rc "$SOCK" -json show workers 2>/dev/null; }
nw=$(workers_json | python3 -c "import json,sys; print(len(json.load(sys.stdin)))" 2>/dev/null)
[ "${nw:-0}" -eq "$Q" ] && pass "show workers reports exactly $Q workers" || fail "expected $Q workers, got ${nw:-0}"
# The placement itself is asserted, not assumed: worker k must list queue k of
# both interfaces. This is the lab-level mirror of TestMultiIfaceMQTopology.
ok=$(workers_json | python3 -c "
import json,sys
ws=json.load(sys.stdin)
good=all(sorted(w.get('queues',[]))==sorted(['${T}u:q%d'%w['id'],'${T}t:q%d'%w['id']]) for w in ws)
print('yes' if good and ws else 'no')" 2>/dev/null)
[ "$ok" = yes ] && pass "each worker lists its own queue of BOTH interfaces (placement visible)" \
    || { fail "worker queue placement is wrong or invisible"; workers_json | sed 's/^/  /'; }

section "neither interface was narrowed"
for ifc in ${T}u ${T}t; do
    n=$(ls -d /sys/class/net/$ifc/queues/rx-* 2>/dev/null | wc -l)
    [ "$n" -eq "$Q" ] && pass "$ifc still has $Q rx queues" \
        || fail "$ifc has $n rx queues, want $Q: something narrowed it"
done

section "traffic crosses BOTH interfaces (tenant -> BVI -> route -> underlay)"
expect_ping "routed host reaches its gateway" $T-r 10.0.0.1
expect_ping "tenant reaches the BVI gateway" $T-t 10.1.0.1
expect_ping "tenant -> routed host across both interfaces" $T-t 10.0.0.10
expect_ping "routed host -> tenant (return path)" $T-r 10.1.0.10

section "distinct flows spread across workers"
innns $T-r python3 -c "from scapy.all import IP,UDP,send
for i in range(200): send(IP(dst='10.1.0.10')/UDP(sport=20000+i,dport=9)/b'x', verbose=0)" 2>/dev/null
sleep 0.5
active=$(workers_json | python3 -c "import json,sys
print(sum(1 for w in json.load(sys.stdin) if w.get('rxPackets',0)>0))" 2>/dev/null)
info "workers that received traffic: ${active:-?}/$Q"
[ "${active:-0}" -ge 2 ] && pass "flows spread across >=2 workers" || fail "traffic did not spread (only ${active:-0} active)"

section "the mixed-queue shape (4+1) builds with the narrow queue SHARED, nothing narrowed"
# A 4-queue interface beside a 1-queue one: four workers, and the three that
# own no queue of the narrow interface still transmit on its only queue,
# serialized by the runner (txq = worker % queues, under a lock).
# Before shared TX existed this shape was refused; the alternative -- quietly
# narrowing the wide interface to match -- is what this section rules out.
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null   # ${T}u's queues go to the next daemon
nsadd $T-n
ip link add ${T}n type veth peer name ${T}n-p 2>/dev/null; _LINK+=(${T}n)  # 1 queue
ip link set ${T}n-p netns $T-n name eth0
ethtool -K ${T}n tx off rx off >/dev/null 2>&1; ip link set ${T}n up
innns $T-n ethtool -K eth0 tx off rx off >/dev/null 2>&1; innns $T-n ip link set eth0 up
innns $T-n ip addr add 10.2.0.10/24 dev eth0; innns $T-n ip route add default via 10.2.0.1
cat >"$RUNDIR/mixed.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}u { driver afxdp; generic; queues $Q; address 10.0.0.1/24; }
    ${T}n { driver afxdp; generic; bridge-domain tenant; }
    irb   { unit 1 { address 10.2.0.1/24; } }
}
bridge-domains { tenant { l3-interface irb.1; } }
routing { table main { } }
EOF
before=$(ls -d /sys/class/net/${T}u/queues/rx-* | wc -l)
MSOCK="$RUNDIR/mixed.sock"
if start_teraplane "$RUNDIR/mixed.conf" "$MSOCK"; then
    pass "teraplane started on a 4-queue + 1-queue config"
    grep -q "transmit queues shared between workers" "$LASTLOG" && grep -q "${T}n:q0" "$LASTLOG" \
        && pass "the startup log names the shared queue (${T}n:q0)" \
        || { fail "no shared-queue log line"; grep -i "topology\|shared" "$LASTLOG" | sed 's/^/  /' | head -5; }
    after=$(ls -d /sys/class/net/${T}u/queues/rx-* | wc -l)
    [ "$after" -eq "$before" ] && pass "${T}u was not narrowed to match ($before -> $after rx queues)" \
        || fail "${T}u was narrowed from $before to $after rx queues"
    mworkers() { rc "$MSOCK" -json show workers 2>/dev/null; }
    ok=$(mworkers | python3 -c "
import json,sys
ws=json.load(sys.stdin)
def want(k): return ['${T}u:q%d'%k] + (['${T}n:q0'] if k==0 else [])
good=len(ws)==$Q and all(sorted(w.get('queues',[]))==sorted(want(w['id'])) for w in ws)
print('yes' if good else 'no')" 2>/dev/null)
    [ "$ok" = yes ] && pass "$Q workers; only worker 0 owns ${T}n:q0, every worker owns its ${T}u queue" \
        || { fail "placement is not the shared-TX shape"; mworkers | sed 's/^/  /'; }
    expect_ping "narrow host reaches the BVI gateway" $T-n 10.2.0.1
    expect_ping "narrow host -> routed host (narrow rx, wide tx)" $T-n 10.0.0.10
    expect_ping "routed host -> narrow host (wide rx, shared narrow tx)" $T-r 10.2.0.10
    # 200 flows enter on the wide interface, spread over its four queues by
    # RSS, and ALL exit on the narrow interface's one queue: workers 1-3 own
    # no queue there and can only have transmitted through the shared one.
    innns $T-n timeout 8 tcpdump -i eth0 -nn -l -c 200 'udp and dst port 9' >"$RUNDIR/narrow-rx.txt" 2>/dev/null &
    tdp=$!
    sleep 0.5
    innns $T-r python3 -c "from scapy.all import IP,UDP,send
for i in range(200): send(IP(dst='10.2.0.10')/UDP(sport=30000+i,dport=9)/b'x', verbose=0)" 2>/dev/null
    wait $tdp 2>/dev/null
    got=$(grep -c "\.9: UDP" "$RUNDIR/narrow-rx.txt" 2>/dev/null || echo 0)
    [ "${got:-0}" -ge 190 ] && pass "narrow host received $got/200 flows through the shared queue" \
        || fail "narrow host received only ${got:-0}/200 flows"
    active=$(mworkers | python3 -c "import json,sys
print(sum(1 for w in json.load(sys.stdin) if w['id']>0 and w.get('rxPackets',0)>0))" 2>/dev/null)
    [ "${active:-0}" -ge 2 ] && pass "$active non-owner workers forwarded into the shared queue" \
        || fail "flows did not reach non-owner workers (only ${active:-0} of $((Q-1)) active)"
    if rc "$MSOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (mixed)"; else pass "panics counter is zero on the mixed topology"; fi
else
    fail "teraplane refused or died on a 4-queue + 1-queue config (the shape must build with a shared queue)"
    sed 's/^/  /' "$LASTLOG" | head -8
fi
SOCK="$MSOCK"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero across $Q workers"; fi
finish
