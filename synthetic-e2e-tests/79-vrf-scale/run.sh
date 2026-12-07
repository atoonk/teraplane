#!/usr/bin/env bash
# 79 — many VRFs at once. Eight routing tables each carry the SAME subnet 10.0.0.0/24 with
# a host on it; every VRF works independently (its host reaches its gateway) and the FIBs
# are isolated — a route in one VRF is invisible in the others, and identical addresses in
# different VRFs never cross. Scenarios 02/43 used 2-3 VRFs; this shows the model holds at
# scale (overlapping-address multi-tenant).
source "$(dirname "$0")/../lib/common.sh"
T=e79
SOCK="$RUNDIR/$T.sock"
N=8

section "Topology ($N VRFs, each with an overlapping 10.0.0.0/24 + a host)"
IFACES=""; TABLES=""
for i in $(seq 1 $N); do
	nsadd $T-h$i; vlink ${T}v$i $T-h$i eth0
	innns $T-h$i ip addr add 10.0.0.10/24 dev eth0; innns $T-h$i ip route add default via 10.0.0.1
	IFACES="$IFACES    ${T}v$i { driver afpacket; table vrf$i; address 10.0.0.1/24; }
"
	TABLES="$TABLES        table vrf$i { }
"
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
$IFACES}
routing {
    table main { }
$TABLES}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "every VRF works independently (same 10.0.0.0/24 in each)"
ok=0
for i in $(seq 1 $N); do _ping $T-h$i "" 10.0.0.1 >/dev/null 2>&1 && ok=$((ok+1)); done
info "VRFs whose host reached its gateway: $ok/$N"
[ "$ok" -eq "$N" ] && pass "all $N VRFs forward on their own 10.0.0.0/24" || fail "only $ok/$N VRFs work"

section "show tables lists all $N VRFs"
miss=0
for i in $(seq 1 $N); do rc "$SOCK" show tables 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "vrf$i" || miss=$((miss+1)); done
[ "$miss" -eq 0 ] && pass "show tables has all $N vrf tables" || fail "$miss tables missing from show tables"

section "FIB isolation: a route added to one VRF is invisible in the others"
rc "$SOCK" route add 10.99.0.0/24 10.0.0.10 -table vrf1 >/dev/null 2>&1; sleep 0.3
expect_show   "vrf1 has the new 10.99.0.0/24 route"        "$SOCK" "10.99.0.0/24" -- show routes -table vrf1
expect_noshow "vrf2 does NOT see vrf1's 10.99.0.0/24"      "$SOCK" "10.99.0.0/24" -- show routes -table vrf2
expect_noshow "vrf8 does NOT see vrf1's 10.99.0.0/24"      "$SOCK" "10.99.0.0/24" -- show routes -table vrf8
expect_noshow "the main table does NOT see it either"      "$SOCK" "10.99.0.0/24" -- show routes

section "identical addresses in different VRFs are independent lookups"
expect_show "vrf3 resolves 10.0.0.10 out its OWN interface ${T}v3" "$SOCK" "dev ${T}v3" -- show route 10.0.0.10 -table vrf3
expect_show "vrf5 resolves 10.0.0.10 out its OWN interface ${T}v5" "$SOCK" "dev ${T}v5" -- show route 10.0.0.10 -table vrf5
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
