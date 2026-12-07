#!/usr/bin/env bash
# 55 — interface lifecycle over a live daemon: adding and removing an interface address
# takes effect immediately (a live edit, no restart), and changing an interface MTU takes
# effect too (a port-restart edit) and reshapes PMTUD. All via commit, asserted by real
# traffic: the new gateway address becomes pingable, a removed one stops answering, and
# after an MTU change the Frag-Needed advertises the new value while forwarding resumes.
#
#   hostA 10.0.0.10 ─ e55a teraplane e55b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e55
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

section "baseline forwarding works"
expect_ping "hostA -> hostB across the router" $T-a 10.0.1.10

section "add a SECOND address to the ingress interface (live, no restart)"
expect_noping "the new gateway .2 is not answerable yet" $T-a 10.0.0.2
expect_ok   "set a second address on ${T}a" rc "$SOCK" set interfaces ${T}a address 10.0.0.2/24
expect_ok   "commit the address add" rc "$SOCK" commit -comment addr-add-55
expect_ping "hostA can now ping the newly-added gateway address 10.0.0.2" $T-a 10.0.0.2
expect_ping "the original address still works too" $T-a 10.0.0.1
expect_show "show interfaces lists the second address" "$SOCK" "10.0.0.2" -- show interfaces

section "remove that address (live) — it stops answering, forwarding unaffected"
expect_ok    "delete the second address" rc "$SOCK" delete interfaces ${T}a address 10.0.0.2/24
expect_ok    "commit the address removal" rc "$SOCK" commit -comment addr-del-55
sleep 0.5; innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1   # settle + re-glean after the commit
expect_noping "the removed address 10.0.0.2 no longer answers" $T-a 10.0.0.2
expect_ping  "the primary address and forwarding are unaffected" $T-a 10.0.1.10

section "change the egress MTU (port-restart edit) — PMTUD reshapes to the new value"
expect_ok "set ${T}b mtu 1400" rc "$SOCK" set interfaces ${T}b mtu 1400
expect_ok "commit the MTU change" rc "$SOCK" commit -comment mtu-55
sleep 1.0   # a port-restart edit re-opens the port; let it settle + re-glean
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1
expect_show "show interfaces reflects mtu 1400" "$SOCK" "1400" -- show interfaces
# under-MTU traffic still forwards after the restart
expect_ping "forwarding resumes after the MTU change" $T-a 10.0.1.10
# an oversize DF packet now yields Frag Needed advertising 1400 (not 1500)
CAP="$RUNDIR/pmtu.pcap"; capture $T-a eth0 "icmp" "$CAP"
OUT=$(innns $T-a ping -M do -s 1450 -c2 -i0.3 -W2 10.0.1.10 2>&1)
sleep 0.3; stop_capture
echo "$OUT" | grep -qiE "frag needed|message too long|mtu ?= ?1400" && pass "ping -M do reports frag-needed / mtu=1400" || { fail "no PMTUD after MTU change: $OUT"; }
pcap_has "the Frag Needed advertises the new mtu 1400" "$CAP" "mtu 1400"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
