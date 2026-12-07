#!/usr/bin/env bash
# 187 — a MAC-flapping flood. An attacker rapidly moves the SAME source MAC between two bridge ports
# (or claims a legit host's MAC from another port), forcing the switch to re-learn constantly - on
# some switches this thrashes the table or DoSes the control plane. teraplane re-learns a moved MAC on
# its new port each time (last-heard-wins) as a normal, cheap operation, so a flap flood does not
# wedge it; legit traffic keeps flowing and the daemon stays healthy.
#
#   hA 10.0.0.10 (port a) / hB 10.0.0.11 (port b) / attacker on port x flaps hA's MAC ─ bridge bd
source "$(dirname "$0")/../lib/common.sh"
T=e187
SOCK="$RUNDIR/$T.sock"

section "Topology (a bridge; an attacker on a third port flaps a MAC)"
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
innns $T-a ping -c1 -W1 10.0.0.11 >/dev/null 2>&1
AMAC=$(innns $T-a cat /sys/class/net/eth0/address)
expect_ping "baseline: hA -> hB (bridged)" $T-a 10.0.0.11

section "the attacker flaps hA's MAC from port x for several seconds under live traffic"
innns $T-a ping -i0.1 -q 10.0.0.11 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
innns $T-x python3 -c "
from scapy.all import *
# claim hA's source MAC from this (wrong) port, thousands of times
sendp([Ether(src='$AMAC',dst='ff:ff:ff:ff:ff:ff')/IP(src='10.0.0.10',dst='10.0.0.255')/UDP(sport=1,dport=9)/Raw(b'flap')]*4000, iface='eth0', verbose=0)
" 2>/dev/null &
FLAP=$!
apiok=0; for i in $(seq 1 12); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.2; done
wait $FLAP 2>/dev/null
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
info "API responded $apiok/12 during the MAC-flap flood"
[ "$apiok" -ge 11 ] && pass "the API stayed responsive under the MAC-flap flood ($apiok/12)" || fail "the flap flood affected the daemon ($apiok/12)"

section "the bridge is consistent after the flap: hA re-learned on its real port"
innns $T-a ping -c1 -W1 10.0.0.11 >/dev/null 2>&1   # hA speaks from its real port again -> re-learn
expect_ping "hA -> hB works (hA re-learned on its correct port)" $T-a 10.0.0.11
expect_ping "hB -> hA works"                                     $T-b 10.0.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
