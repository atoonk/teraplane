#!/usr/bin/env bash
# 251 — link bundling (bond) basic load-balance + interop with a plain L2 switch. teraplane runs bond0 over
# two physical member links whose far ends are enslaved into a Linux bridge, with a host beyond it. The
# bond owns one MAC/address; egress is load-balanced across the members by 5-tuple hash, and ingress on
# either member is accepted as the bond. This asserts: reachability both ways over the bond, egress
# spreads across BOTH members with per-flow stickiness, RX works on either member, and `show bond` reports
# the members with their TX split. (A static/on bond to a plain bridge makes the bridge see the bond MAC
# on two ports - forward load-balancing still works; an ICMP session hashes L3-only so ping is stable.)
#
#   gen 10.0.0.10 ─ e251i teraplane ┬ e251m0 ┐ (bridge) ─ host 10.0.9.10
#                    bond0 10.0.9.1 └ e251m1 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e251
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (gen host; bond0 over two members into a Linux bridge; dest host)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
# a plain L2 switch
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
# bond members: teraplane binds the root ends (afpacket); the far ends are bridge ports
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
# dest host beyond the bridge
vlink ${T}h $T-h eth0
ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1

section "the bond forwards both ways (a plain switch on the far side)"
expect_show "show bond lists bond0 with both members" "$SOCK" "${T}m0" -- show bond
expect_ping "gen -> host across the bond"  $T-g 10.0.9.10
expect_ping "host -> gen back through the bond (RX on a member is accepted)" $T-h 10.0.0.10

section "the bond owns the bundle's link-local; a member has none of its own"
llof() { rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c "import json,sys
i=[i for i in json.load(sys.stdin) if i['name']=='$1']
print(' '.join([a for a in (i[0].get('addresses') or []) if a.startswith('fe80')]) if i else 'ABSENT')"; }
BLL=$(llof bond0); BLL=${BLL%%/*}
case "$BLL" in fe80:*) pass "show interfaces lists bond0's link-local $BLL";; *) fail "bond0 lists no link-local [$BLL]";; esac
for m in ${T}m0 ${T}m1; do
	got=$(llof "$m")
	[ -z "$got" ] && pass "member $m has no link-local of its own (the bond answers)" || fail "member $m lists link-local [$got]"
done
IMAC=$(cat /sys/class/net/${T}i/address) # the router port the host sends to
sleep 1 # let the far-side bridge learn the bond MAC and the host finish its RS
got=$(innns $T-h ping6 -c4 -i 0.3 -W1 "$BLL%eth0" 2>&1 | grep -c "bytes from $BLL")
[ "$got" -ge 2 ] && pass "host pings the bond's link-local $BLL over a member ($got replies)" || fail "no echo replies from the bond's link-local $BLL ($got)"

section "egress load-balances across BOTH member links, per-flow sticky"
C0="$RUNDIR/m0.pcap"; C1="$RUNDIR/m1.pcap"
ip netns exec $T-g true 2>/dev/null # no-op keeps set -e happy
tcpdump -ln -i ${T}m0b --immediate-mode -w "$C0" "udp and dst 10.0.9.10" >/dev/null 2>&1 & Q0=$!
tcpdump -ln -i ${T}m1b --immediate-mode -w "$C1" "udp and dst 10.0.9.10" >/dev/null 2>&1 & Q1=$!
sleep 0.4
innns $T-g python3 -c "
from scapy.all import *
# 300 distinct flows (vary source port) to the one host so the 5-tuple hash spreads
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=20000+i,dport=9)/Raw(b'x') for i in range(300)], iface='eth0', inter=0.002, verbose=0)
" 2>/dev/null
sleep 0.8; kill $Q0 $Q1 2>/dev/null; wait $Q0 $Q1 2>/dev/null
n0=$(tcpdump -nr "$C0" 2>/dev/null | grep -c "10.0.9.10.9"); n1=$(tcpdump -nr "$C1" 2>/dev/null | grep -c "10.0.9.10.9")
tot=$((n0+n1))
info "egress split across members: m0=$n0 m1=$n1 (total $tot)"
[ "$tot" -ge 150 ] && pass "the flows egressed the bond ($tot captured across members)" || fail "too few flows egressed the bond ($tot)"
[ "$n0" -ge 1 ] && [ "$n1" -ge 1 ] && pass "BOTH member links carried traffic (load-balanced)" || fail "a member link got no traffic (m0=$n0 m1=$n1)"

section "a single flow pins to one member"
CS="$RUNDIR/s.pcap"
tcpdump -ln -i ${T}m0b --immediate-mode -w "$CS" "udp and dst 10.0.9.10 and src port 5555" >/dev/null 2>&1 & QS=$!
sleep 0.3
innns $T-g python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=5555,dport=9)/Raw(b'y')]*20, iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
sleep 0.5; kill $QS 2>/dev/null; wait $QS 2>/dev/null
sm0=$(tcpdump -nr "$CS" 2>/dev/null | grep -c "10.0.9.10.9")
# all-or-nothing on m0: the fixed flow hashes to exactly one member
if [ "$sm0" -eq 0 ] || [ "$sm0" -ge 18 ]; then pass "the fixed flow is pinned to one member (m0 saw $sm0/20)"; else fail "a single flow split across members (m0 saw $sm0/20)"; fi

section "a bond is a first-class interface: it shows up in show interfaces with its own MAC and RX+TX"
SI=$(rc "$SOCK" show interfaces 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
brow=$(echo "$SI" | awk '$1=="bond0"')
info "show interfaces bond0: $brow"
echo "$brow" | grep -qE "02:bd:[0-9a-f]{2}" && pass "show interfaces lists bond0 with its real bond MAC (not 00:00:00)" || fail "bond0 MAC wrong in show interfaces: $brow"
btx=$(echo "$brow" | grep -oE '[0-9]+' | sort -rn | head -1)
[ "${btx:-0}" -ge 1 ] && pass "show interfaces shows nonzero counters for bond0 (RX/TX aggregated over members)" || fail "bond0 counters all zero in show interfaces"

section "show bond now reports per-member RX (not just TX)"
# drive some RX on the members: host -> gen (arrives on a member, classifies as the bond)
innns $T-h ping -c5 -i0.2 -W1 10.0.0.10 >/dev/null 2>&1
SB=$(rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
echo "$SB" | head -1 | grep -q "RX-PKTS" && pass "show bond has an RX-PKTS column" || fail "show bond is missing per-member RX ($(echo "$SB" | head -1))"
# RX-PKTS is column 6 (BOND MAC MEMBER PORT LINK RX-PKTS RX-BYTES TX-PKTS TX-BYTES); sum across members
rxsum=$(echo "$SB" | awk '$3 ~ /'"$T"'m/ {s+=$6} END{print s+0}')
info "per-member RX total in show bond: $rxsum"
[ "${rxsum:-0}" -ge 1 ] && pass "per-member RX is counted on the members that received traffic" || fail "per-member RX is zero despite host->gen traffic"

section "the box is healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
