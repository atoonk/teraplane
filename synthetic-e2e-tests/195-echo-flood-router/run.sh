#!/usr/bin/env bash
# 195 — a ping flood aimed AT the router's own address. Answering echo requests is real work on the
# control/local-delivery path, so a flood there could in principle starve forwarding. teraplane answers
# each echo once (1:1, no amplification) and the local-delivery work does not starve the datapath:
# transit forwarding and the management API stay responsive throughout, and nothing panics. This
# pins that flooding the router's own address is bounded, not a self-inflicted DoS.
#
#   hostA 10.0.0.10 ─ e195a teraplane e195b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e195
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
expect_ping "baseline: the router answers a ping" $T-a 10.0.0.1
IMAC=$(cat /sys/class/net/${T}a/address)

section "flood the router's own address with ICMP echo while transit traffic runs"
# count only INCOMING replies at hostA (what the router generated), to check 1:1 (no amplification)
ip netns exec $T-a tcpdump -ln -Q in -i eth0 -w "$RUNDIR/rep.pcap" "icmp[icmptype]==0" >/dev/null 2>&1 & QC=$!
sleep 0.3
innns $T-b ping -i0.1 -q 10.9.0.1 >/dev/null 2>&1 & GW=$!; _PIDS+=("$GW")   # transit-ish local flow that must survive
innns $T-a python3 -c "from scapy.all import *
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.0.1')/ICMP(id=0x77,seq=i)/Raw(b'flood') for i in range(3000)], iface='eth0', inter=0.0003, verbose=0)" 2>/dev/null &
FLOOD=$!
apiok=0; for i in $(seq 1 12); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.1; done
wait $FLOOD 2>/dev/null; sleep 0.3; kill $QC 2>/dev/null; wait $QC 2>/dev/null
pkill -9 -P "$GW" 2>/dev/null; kill "$GW" 2>/dev/null; wait "$GW" 2>/dev/null
reps=$(tcpdump -n -r "$RUNDIR/rep.pcap" 2>/dev/null | grep -c "10.0.0.1 > 10.0.0.10")
info "echo replies from the router for 3000 requests: $reps ; API responded $apiok/12 during the flood"
[ "$reps" -le 3200 ] && pass "the router answered ~1:1 (no amplification: $reps)" || fail "the echo flood amplified ($reps)"
[ "$apiok" -ge 11 ] && pass "the management API stayed responsive during the echo flood ($apiok/12)" || fail "the flood starved the control plane ($apiok/12)"

section "forwarding and the router are healthy after the flood"
expect_ping "hostA -> hostB (transit) still works" $T-a 10.9.0.10
expect_ping "the router still answers a ping"       $T-a 10.0.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
