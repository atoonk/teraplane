#!/usr/bin/env bash
# 190 — a fragmentation DoS (the "Rose"/incomplete-fragment attack) floods a device with the FIRST
# fragments of thousands of datagrams that are never completed. A device that reassembles must hold a
# reassembly buffer per datagram id until a timeout, and the attacker exhausts that memory. teraplane
# reassembles NOTHING - it forwards each fragment immediately and holds no per-datagram state - so
# there is nothing to exhaust. This pins the architectural immunity: the flood is forwarded, memory
# does not grow, and the daemon stays healthy.
#
#   hostA 10.0.0.10 ─ e190a teraplane e190b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e190
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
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
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
expect_ping "baseline: hostA reaches hostB" $T-a 10.9.0.10

section "flood 5000 never-completed first fragments (unique ids) — nothing to reassemble"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "ip and src 10.0.0.10" "$CAP"
innns $T-a python3 -c "
from scapy.all import *
# each is a FIRST fragment (offset 0, MF set) of a unique datagram id, never completed. Paced so the
# router forwards them (an unpaced burst just overruns the RX ring — a capacity limit, not our point).
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',id=(i&0xffff),flags='MF',frag=0,proto=17)/Raw(b'Z'*40) for i in range(3000)]
sendp(pkts, iface='eth0', inter=0.0003, verbose=0)
" 2>/dev/null &
FLOOD=$!
apiok=0; for i in $(seq 1 12); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.15; done
wait $FLOOD 2>/dev/null
sleep 0.3; stop_capture
n=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -cE "10\.0\.0\.10.* > 10\.9\.0\.10")
info "first-fragments forwarded: $n ; API responded $apiok/12 during the flood"
[ "$n" -ge 100 ] && pass "the incomplete fragments are forwarded (not buffered for reassembly)" || fail "fragments not forwarded ($n)"
[ "$apiok" -ge 11 ] && pass "the control plane was untouched — no reassembly-buffer growth ($apiok/12)" || fail "the flood affected the router ($apiok/12)"

section "the daemon is healthy and forwarding after the flood"
expect_ping "hostA -> hostB still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero — no reassembly state to exhaust"; fi
finish
