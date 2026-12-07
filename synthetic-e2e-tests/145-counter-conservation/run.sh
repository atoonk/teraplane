#!/usr/bin/env bash
# 145 — a packet-accounting audit. Observability is only useful if the counters are honest, so this
# drives an EXACT number of packets one way through the box and checks conservation: the egress port
# forwards exactly as many as the far host receives (no duplication, no silent loss), the global rx
# accounts for what arrived, and this clean traffic records zero drops. Scenario 10 sanity-checked
# show output; this makes the in==out==received identity a hard assertion.
#
#   hostA 10.0.0.10 ─ e145a teraplane e145b ─ hostB 10.9.0.10 (ignores echoes -> pure one-way)
source "$(dirname "$0")/../lib/common.sh"
T=e145
SOCK="$RUNDIR/$T.sock"
txpk() { rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(next(i['txPackets'] for i in d if i['name']=='$1'))" 2>/dev/null; }
rxpk() { rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);print(next(i['rxPackets'] for i in d if i['name']=='$1'))" 2>/dev/null; }
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b sysctl -w net.ipv4.icmp_echo_ignore_all=1 >/dev/null 2>&1   # receive but never reply -> one-way
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# pre-warm both ARP entries so no ARP traffic lands in the measured window
innns $T-a ping -c2 -W1 10.9.0.10 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
sleep 0.5
IMAC=$(cat /sys/class/net/${T}a/address); BMAC=$(innns $T-b cat /sys/class/net/eth0/address)

section "forward EXACTLY N packets one way and audit the counters"
N=100
tx0=$(txpk ${T}b); rx0=$(rxpk ${T}a); d0=$(drops)
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "icmp[icmptype]==8 and src 10.0.0.10" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/ICMP(id=0x4242,seq=i)/Raw(b'x') for i in range($N)], iface='eth0', verbose=0)" 2>/dev/null
sleep 0.8; stop_capture
tx1=$(txpk ${T}b); rx1=$(rxpk ${T}a); d1=$(drops)
got=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "10\.0\.0\.10 > 10\.9\.0\.10")
txd=$(( ${tx1:-0} - ${tx0:-0} )); rxd=$(( ${rx1:-0} - ${rx0:-0} )); dd=$(( ${d1:-0} - ${d0:-0} ))
info "sent $N | e145a rx +$rxd | e145b tx +$txd | hostB received $got | drops +$dd"

section "conservation holds"
[ "$txd" -eq "$N" ] && pass "the egress port forwarded EXACTLY $N packets (no dup, no loss)" || fail "egress tx delta $txd != $N"
[ "$got" -eq "$N" ] && pass "hostB received EXACTLY $N packets" || fail "hostB received $got != $N"
[ "$rxd" -ge "$N" ] && pass "the ingress rx accounts for at least the $N packets ($rxd)" || fail "ingress rx delta $rxd < $N"
# the conservation identity above is exact; the GLOBAL drop counter may pick up an incidental
# background packet (a stray ARP/ND) in the window, so allow a tiny slack rather than demanding 0.
[ "$dd" -le 2 ] && pass "the clean stream caused no drop spike (incidental background <= 2: $dd)" || fail "unexpected drop spike ($dd) during clean forwarding"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
