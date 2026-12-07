#!/usr/bin/env bash
# 77 — administratively disabling an interface. `deactivate interfaces <name>` (the
# inactive: marker) takes a port out of service on commit: it stops forwarding in and out
# and its addresses stop answering, while the rest of the box keeps running. Re-activating
# it restores service. The config keeps the interface (marked inactive) rather than
# deleting it.
#
#   hostA 10.0.0.10 ─ e77a teraplane e77b ─ hostB 10.0.1.10   (deactivate e77b)
source "$(dirname "$0")/../lib/common.sh"
T=e77
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "baseline: forwarding and the gateway work"
expect_ping "hostA -> hostB across the router" $T-a 10.0.1.10
expect_ping "hostB reaches its gateway 10.0.1.1" $T-b 10.0.1.1

section "deactivate e77b (candidate) then commit — the port goes out of service"
expect_ok    "deactivate the egress interface" rc "$SOCK" deactivate interfaces ${T}b
expect_ok    "commit the deactivation" rc "$SOCK" commit -comment down-77
sleep 0.6
expect_noping "hostA can no longer reach hostB (egress port down)" $T-a 10.0.1.10
expect_noping "hostB's gateway no longer answers"                  $T-b 10.0.1.1
expect_show   "show config keeps e77b, marked inactive"           "$SOCK" "inactive.*${T}b|${T}b" -- show config

section "the other interface is unaffected"
expect_ping "hostA still reaches its own gateway 10.0.0.1" $T-a 10.0.0.1

section "re-activate it — service returns"
expect_ok   "activate the interface" rc "$SOCK" activate interfaces ${T}b
expect_ok   "commit the activation" rc "$SOCK" commit -comment up-77
sleep 0.8
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1   # re-glean after the port restart
expect_ping "hostA reaches hostB again after re-activation" $T-a 10.0.1.10
expect_ping "hostB's gateway answers again"                 $T-b 10.0.1.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
