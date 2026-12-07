#!/usr/bin/env bash
# 161 — a routing loop is survivable because of the TTL. Two routers each default-route to the OTHER,
# so a packet to a destination neither can reach ping-pongs between them - but every hop decrements
# the TTL, so after at most 255 bounces it hits 0 and is dropped with an ICMP Time Exceeded. There is
# no infinite loop, the Time-Exceeded generation is rate-limited (so a flood of looping packets can't
# be amplified into an ICMP storm), and both daemons stay healthy. Legitimate traffic (to a real
# destination behind R2) is unaffected. This is the L3 counterpart to "there is no STP at L2".
#
#   hostA 10.0.0.10 ─ R1 (10.0.0.1 / 10.1.0.1) ── R2 (10.1.0.2 / 10.2.0.1) ─ hostB 10.2.0.10
#   R1 default -> R2 ; R2 default -> R1  (a mutual-default loop)
source "$(dirname "$0")/../lib/common.sh"
T=e161
R1="$RUNDIR/r1.sock"; R2="$RUNDIR/r2.sock"

section "Topology (two routers with mutual default routes)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
# R1<->R2 transit veth (each daemon binds one end)
ip link add ${T}x1 type veth peer name ${T}x2 2>/dev/null; _LINK+=(${T}x1)
ip link set ${T}x1 up; ip link set ${T}x2 up
ethtool -K ${T}x1 tx off rx off >/dev/null 2>&1; ethtool -K ${T}x2 tx off rx off >/dev/null 2>&1
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.2.0.10/24 dev eth0; innns $T-b ip route add default via 10.2.0.1
cat >"$RUNDIR/r1.conf" <<EOF
system { hostname ${T}-r1; }
interfaces {
    ${T}a  { driver afpacket; address 10.0.0.1/24; }
    ${T}x1 { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.1.0.2; } } }
EOF
cat >"$RUNDIR/r2.conf" <<EOF
system { hostname ${T}-r2; }
interfaces {
    ${T}x2 { driver afpacket; address 10.1.0.2/24; }
    ${T}b  { driver afpacket; address 10.2.0.1/24; }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.1.0.1; } } }
EOF
start_teraplane "$RUNDIR/r1.conf" "$R1" || { fail "R1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/r2.conf" "$R2" || { fail "R2 start"; finish; exit 1; }
# warm the R1<->R2 neighbor resolution from each router's dataplane
rc "$R1" ping 10.1.0.2 -count 2 >/dev/null 2>&1; rc "$R2" ping 10.1.0.1 -count 2 >/dev/null 2>&1
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.2.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "legitimate traffic through the loop pair still works"
expect_ping "hostA -> hostB (10.2.0.10, a real destination behind R2)" $T-a 10.2.0.10

section "a packet to an unreachable destination loops, then dies at TTL 0 with Time Exceeded"
CAP="$RUNDIR/a.pcap"; capture $T-a eth0 "icmp" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='198.18.7.7',ttl=64)/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=1, verbose=0)" 2>/dev/null
sleep 0.6; stop_capture
pcap_has "hostA got an ICMP Time Exceeded (the loop terminated at TTL 0, not infinite)" "$CAP" "time exceeded"

section "a flood of looping packets is bounded + rate-limited (no ICMP storm, no meltdown)"
CAP2="$RUNDIR/flood.pcap"; capture $T-a eth0 "icmp" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='198.18.7.7',ttl=64)/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=40, verbose=0)" 2>/dev/null
sleep 1.0; stop_capture
te=$(tcpdump -n -r "$CAP2" 2>/dev/null | grep -c "time exceeded")
info "Time Exceeded returned for a 40-packet loop flood: $te"
[ "$te" -ge 1 ] && [ "$te" -lt 40 ] && pass "Time Exceeded was rate-limited ($te for 40 looping packets)" || fail "Time Exceeded not rate-limited as expected ($te)"

section "both daemons are healthy after the loop flood"
expect_ping "legitimate hostA -> hostB still works after the flood" $T-a 10.2.0.10
expect_show "R1 API still responsive" "$R1" "generation" -- status
expect_show "R2 API still responsive" "$R2" "generation" -- status
if rc "$R1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "R1 panicked"; else pass "R1 panics counter is zero"; fi
if rc "$R2" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "R2 panicked"; else pass "R2 panics counter is zero"; fi
finish
