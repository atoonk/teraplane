#!/usr/bin/env bash
# 51 — observability of the forwarding engine: `show workers` (per-worker RX/TX) and
# `show graph` (per-node call/vector counters) must reflect real traffic. We warm the
# neighbor caches, snapshot the counters, push a known burst of routed v4 and v6 packets,
# and assert the right graph nodes advanced by ~the expected amount and the worker's
# RX/TX climbed. This is how an operator confirms packets take the path they expect.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e51a teraplane e51b ─ hostB 10.0.1.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e51
SOCK="$RUNDIR/$T.sock"

section "Topology (dual-stack, routed)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:b::1/64; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# warm ARP + ND so the measured burst is pure forwarding
innns $T-a ping  -c1 -W1 10.0.1.10 >/dev/null 2>&1
innns $T-a ping6 -c1 -W1 2001:db8:b::10 >/dev/null 2>&1
sleep 0.3

# helpers to read a graph node's VECTORS count and the worker-0 RX/TX
gvec() { rc "$SOCK" show graph 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v n="$1" '$1==n{print $3}'; }
wrx()  { rc "$SOCK" show workers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="0"{print $3}'; }
wtx()  { rc "$SOCK" show workers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="0"{print $4}'; }

section "a v4 forwarding burst advances ip4-input / ip4-lookup / ip4-rewrite"
r4a=$(gvec ip4-rewrite); rxa=$(wrx); txa=$(wtx)
innns $T-a ping -c10 -i0.1 -q 10.0.1.10 >/dev/null 2>&1
sleep 0.3
r4b=$(gvec ip4-rewrite); rxb=$(wrx); txb=$(wtx)
d4=$(( ${r4b:-0} - ${r4a:-0} )); drx=$(( ${rxb:-0} - ${rxa:-0} )); dtx=$(( ${txb:-0} - ${txa:-0} ))
info "ip4-rewrite +$d4 ; worker0 rx +$drx tx +$dtx"
[ "$d4" -ge 10 ] && pass "ip4-rewrite advanced by ≥10 (the forwarded echo requests + replies)" || fail "ip4-rewrite only advanced $d4"
[ "$drx" -ge 10 ] && pass "worker RX climbed with the burst" || fail "worker RX did not climb ($drx)"
[ "$dtx" -ge 10 ] && pass "worker TX climbed with the burst" || fail "worker TX did not climb ($dtx)"

section "a v6 forwarding burst advances ip6-input / ip6-rewrite"
r6a=$(gvec ip6-rewrite)
innns $T-a ping6 -c10 -i0.1 -q 2001:db8:b::10 >/dev/null 2>&1
sleep 0.3
r6b=$(gvec ip6-rewrite)
d6=$(( ${r6b:-0} - ${r6a:-0} ))
info "ip6-rewrite +$d6"
[ "$d6" -ge 10 ] && pass "ip6-rewrite advanced by ≥10 (v6 forwarding traversed the v6 node)" || fail "ip6-rewrite only advanced $d6"

section "the graph shows the ethernet-input entry node and a sane VEC/CALL"
# `show graph` can momentarily return empty right after a heavy poll burst (the worker
# is busy building the snapshot); poll it until it renders.
sleep 0.5
vc=""; g=""
for i in $(seq 1 12); do
	g=$(rc "$SOCK" show graph 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
	vc=$(echo "$g" | awk '$1=="ethernet-input"{print $4}')
	[ -n "$vc" ] && break
	sleep 0.3
done
echo "$g" | grep -qE "ethernet-input" && pass "show graph lists the ethernet-input entry node" || fail "ethernet-input not in show graph"
# (ip4-rewrite / ip6-rewrite existence is already proven by the +20 deltas above)
# VEC/CALL for ethernet-input is >= 1.0 (vectors per call, batching)
awk "BEGIN{exit !(${vc:-0} >= 1.0)}" && pass "ethernet-input VEC/CALL is ≥ 1.0 ($vc)" || fail "implausible VEC/CALL ($vc)"

section "show workers lists worker 0"
expect_show "show workers has a worker row" "$SOCK" "^0 |^ID" -- show workers
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
