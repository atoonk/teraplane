#!/usr/bin/env bash
# 102 — multi-queue / worker scaling. Teraplane's model is "one worker per RX queue";
# `queues N` on an AF_XDP interface spins up N workers that share read-only forwarding
# state. We drive a multi-queue veth and assert N workers exist, the datapath still serves
# the interface, and distinct flows actually SPREAD across more than one worker's RX (the
# whole point of multi-queue). Multi-INTERFACE multi-queue AF_XDP (worker k owns
# queue k of every interface) is covered by 356; this keeps the single-interface
# form.
source "$(dirname "$0")/../lib/common.sh"
T=e102
SOCK="$RUNDIR/$T.sock"
Q=4

section "Topology (one AF_XDP interface with $Q RX queues)"
nsadd $T-h
# a multi-queue veth so afxdp can bind $Q queues
ip link add ${T}a numrxqueues $Q numtxqueues $Q type veth peer name ${T}a-p 2>/dev/null; _LINK+=(${T}a)
ip link set ${T}a-p netns $T-h name eth0
ethtool -K ${T}a tx off rx off >/dev/null 2>&1; innns $T-h ethtool -K eth0 tx off rx off >/dev/null 2>&1
ip link set ${T}a up; innns $T-h ip link set eth0 up
innns $T-h ip addr add 10.0.0.10/24 dev eth0; innns $T-h ip route add default via 10.0.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afxdp; generic; queues $Q; address 10.0.0.1/24; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start (multi-queue afxdp)"; finish; exit 1; }

section "queues N created N workers"
nw=$(rc "$SOCK" show workers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE '^[0-9]')
info "worker rows: $nw"
[ "${nw:-0}" -eq "$Q" ] && pass "show workers reports exactly $Q workers (one per RX queue)" || fail "expected $Q workers, got $nw"

section "the datapath still serves the interface (ARP + local)"
expect_ping "the host reaches the multi-queue gateway 10.0.0.1" $T-h 10.0.0.1

section "distinct flows SPREAD across more than one worker's RX queue"
r0=$(rc "$SOCK" -json show workers 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin); w=d if isinstance(d,list) else d.get('workers',[]); print(sum(1 for x in w if x.get('rxPackets',x.get('rx',0))>0))" 2>/dev/null)
# many distinct flows -> the veth hashes them across its TX queues -> teraplane's RX queues
innns $T-h python3 -c "from scapy.all import IP,UDP,send
for i in range(200): send(IP(dst='10.0.0.1')/UDP(sport=20000+i,dport=9)/b'x', verbose=0)" 2>/dev/null
sleep 0.5
active=$(rc "$SOCK" -json show workers 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin); w=d if isinstance(d,list) else d.get('workers',[]); print(sum(1 for x in w if x.get('rxPackets',x.get('rx',0))>0))" 2>/dev/null)
info "workers that received traffic: ${active:-?}/$Q"
[ "${active:-0}" -ge 2 ] && pass "flows spread across ≥2 worker RX queues (multi-queue distributing)" || fail "traffic did not spread across queues (only ${active:-0} active)"

section "the multi-queue datapath is healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero across $Q workers"; fi

section "show interfaces has the running queue count, written or not"
expect_show "$Q queues, as configured" "$SOCK" "^${T}a +afxdp +[0-9a-f:]+ +1500 +$Q " -- show interfaces
expect_ok "delete the queue count" rc "$SOCK" delete interfaces ${T}a queues
expect_ok "commit it" rc "$SOCK" commit -comment default
want=$(( $(nproc) < Q ? $(nproc) : Q ))
expect_show "$want queues, taken from the NIC" "$SOCK" "^${T}a +afxdp +[0-9a-f:]+ +1500 +$want " -- show interfaces

finish
