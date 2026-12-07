#!/usr/bin/env bash
# 182 — CAM-table exhaustion (MAC flooding). The classic switch attack floods thousands of bogus
# source MACs to overflow the forwarding table and force fail-open flooding (or, worse, an unbounded
# memory blow-up). teraplane's L2 FIB is a FIXED 32K-slot table (24K max load per worker): when it fills,
# new MACs simply are not learned (the frame floods) - there is no unbounded growth and no crash. So
# a flood of ~30k distinct source MACs cannot exhaust memory or wedge the daemon, and the legit
# stations learned earlier keep switching to each other. This pins the bounded, fail-safe behavior.
#
#   hA 10.0.0.10 / hB 10.0.0.11 ─ bridge-domain bd (e182a/e182b/e182x) teraplane ; hX floods bogus MACs
source "$(dirname "$0")/../lib/common.sh"
T=e182
SOCK="$RUNDIR/$T.sock"

section "Topology (a bridge with two legit hosts + a flooding port)"
nsadd $T-a; nsadd $T-b; nsadd $T-x
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}x $T-x eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-b ip addr add 10.0.0.11/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; bridge-domain bd; }
    ${T}b { driver afpacket; bridge-domain bd; }
    ${T}x { driver afpacket; bridge-domain bd; }
}
bridge-domains {
    bd {
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.11 >/dev/null 2>&1   # learn the two legit MACs
expect_ping "baseline: hA -> hB (bridged)" $T-a 10.0.0.11

section "flood ~30k distinct source MACs (exceeds the 24k table load) — the daemon must not crash"
innns $T-x python3 -c "
from scapy.all import *
import random
pkts=[]
for i in range(30000):
    smac='02:%02x:%02x:%02x:%02x:%02x' % ((i>>24)&0xff,(i>>16)&0xff,(i>>8)&0xff,i&0xff,random.randint(0,255))
    dmac='06:00:00:%02x:%02x:%02x' % (random.randint(0,255),random.randint(0,255),random.randint(0,255))
    pkts.append(Ether(src=smac,dst=dmac)/IP(src='10.0.0.200',dst='10.0.0.201')/UDP(sport=1,dport=2)/Raw(b'x'))
sendp(pkts, iface='eth0', verbose=0)
" 2>/dev/null &
FLOOD=$!
apiok=0; for i in $(seq 1 15); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.2; done
wait $FLOOD 2>/dev/null
info "API responded $apiok/15 during the MAC flood"
[ "$apiok" -ge 14 ] && pass "the API stayed responsive during the 30k-MAC flood (no wedge/OOM)" || fail "the daemon was affected by the MAC flood ($apiok/15)"

section "legit stations still switch, and the daemon is healthy (bounded, fail-safe)"
expect_ping "hA -> hB still works after the CAM flood" $T-a 10.0.0.11
expect_ping "hB -> hA still works after the CAM flood" $T-b 10.0.0.10
expect_show "the daemon still serves its config after the flood (interfaces intact)" "$SOCK" "${T}a" -- show interfaces
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (CAM flood crashed teraplane)"; else pass "panics counter is zero — the L2 table is bounded, not exhaustible"; fi
finish
