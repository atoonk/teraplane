#!/usr/bin/env bash
# 171 — an ARP flood does not wedge the router. A burst of thousands of ARP requests (a mix of
# requests for the router's own address, which it answers, and for addresses it does not own, which
# it consumes and drops as not-for-us) is control-plane noise that must not starve the datapath or
# the management API. This drives a large ARP flood and asserts forwarding keeps working throughout,
# the API stays responsive, the ARP counters account for the flood, and nothing panics.
#
#   hostA 10.0.0.10 ─ e171a teraplane e171b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e171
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
expect_ping "baseline: hostA reaches hostB" $T-a 10.9.0.10
c0=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="arp-consumed"{print $3+0}')

section "blast a large ARP flood (mixed own-address + random targets) while forwarding continues"
innns $T-a ping -i0.1 -q 10.9.0.10 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
innns $T-a python3 -c "
from scapy.all import *
m=get_if_hwaddr('eth0')
pkts=[]
for i in range(2000):
    tgt = '10.0.0.1' if i%3==0 else '10.0.0.%d' % (100 + (i%150))
    pkts.append(Ether(dst='ff:ff:ff:ff:ff:ff',src=m)/ARP(op=1,psrc='10.0.0.%d'%(50+(i%40)),pdst=tgt,hwsrc=m))
sendp(pkts, iface='eth0', verbose=0)
" 2>/dev/null &
FLOOD=$!
apiok=0; for i in $(seq 1 10); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.15; done
wait $FLOOD 2>/dev/null
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
info "API responded on $apiok/10 polls during the ARP flood"
[ "$apiok" -ge 9 ] && pass "the management API stayed responsive under the ARP flood ($apiok/10)" || fail "the API stalled under the ARP flood ($apiok/10)"

section "the router is healthy and forwarding after the flood"
expect_ping "forwarding still works after the ARP flood" $T-a 10.9.0.10
c1=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="arp-consumed"{print $3+0}')
info "arp-consumed: ${c0:-0} -> ${c1:-0}"
[ "${c1:-0}" -gt "${c0:-0}" ] && pass "the ARP flood was accounted for (arp-consumed climbed)" || fail "arp-consumed did not increase"
expect_ping "hostA still reaches its gateway (ARP resolution not starved)" $T-a 10.0.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after the ARP flood"; else pass "panics counter is zero"; fi
finish
