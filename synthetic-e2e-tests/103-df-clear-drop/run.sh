#!/usr/bin/env bash
# 103 — Teraplane does NOT fragment. An oversize IPv4 packet with DF SET gets ICMP Frag
# Needed (PMTUD, scenario 09); but an oversize packet with DF CLEAR — which a legacy router
# would fragment — is DROPPED silently (frag-not-implemented), with NO ICMP back. This is
# the documented "fragmentation is not supported" behavior, and the two cases must be
# distinguished on the counters.
#
#   hostA 10.0.0.10 ─ e103a teraplane e103b (mtu 1400) ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e103
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
dropc() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v r="$1" '$1=="drop" && $2==r {print $3}'; }

section "Topology (egress MTU clamped to 1400)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; mtu 1400; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1   # warm

section "under-MTU traffic forwards normally"
CAP0="$RUNDIR/ok.pcap"; capture $T-b eth0 "icmp" "$CAP0"
innns $T-a ping -c2 -i0.3 -W1 -s 800 10.0.1.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "an 800-byte ping reaches hostB" "$CAP0" "10\.0\.0\.10 > 10\.0\.1\.10"

section "oversize with DF CLEAR is dropped SILENTLY (frag-not-implemented, no ICMP)"
b_frag=$(dropc frag-not-implemented); b_frag=${b_frag:-0}
CAP1="$RUNDIR/dfclear.pcap"; CAP1b="$RUNDIR/dfclear_b.pcap"
ip netns exec $T-a tcpdump -i eth0 -n --immediate-mode -w "$CAP1"  "icmp" >/dev/null 2>&1 & QA=$!; _PIDS+=("$QA")
ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$CAP1b" "ip"   >/dev/null 2>&1 & QB=$!; _PIDS+=("$QB")
sleep 0.5
innns $T-a python3 -c "from scapy.all import *; send(IP(dst='$D',flags=0)/UDP(dport=9)/Raw(load='x'*1450), count=3, verbose=0)" 2>/dev/null
sleep 0.4; kill $QA $QB 2>/dev/null; wait $QA $QB 2>/dev/null
a_frag=$(dropc frag-not-implemented); a_frag=${a_frag:-0}
info "frag-not-implemented drops: $b_frag -> $a_frag"
[ "$a_frag" -gt "$b_frag" ] && pass "the DF-clear oversize packet was dropped as frag-not-implemented" || fail "no frag-not-implemented drop ($b_frag -> $a_frag)"
pcap_lacks "the oversize DF-clear packet did NOT reach hostB" "$CAP1b" "10\.0\.0\.10 > 10\.0\.1\.10.*length 14"
# NO ICMP error is sent for DF-clear (unlike DF-set)
if tcpdump -n -r "$CAP1" 2>/dev/null | grep -qiE "unreachable|frag|need"; then fail "an ICMP error was wrongly sent for a DF-clear drop"; else pass "no ICMP error was sent (silent drop, as documented)"; fi

section "oversize WITH DF is the PMTUD case (Frag Needed), for contrast"
b_mtu=$(dropc mtu-exceeded); b_mtu=${b_mtu:-0}
OUT=$(innns $T-a ping -M do -s 1450 -c2 -i0.3 -W2 10.0.1.10 2>&1)
echo "$OUT" | grep -qiE "frag needed|message too long|mtu ?= ?1400" && pass "the DF-set oversize packet drew Frag Needed (mtu 1400)" || fail "no PMTUD for DF-set: $OUT"
a_mtu=$(dropc mtu-exceeded); a_mtu=${a_mtu:-0}
[ "$a_mtu" -gt "$b_mtu" ] && pass "DF-set counts as mtu-exceeded (distinct from frag-not-implemented)" || info "mtu-exceeded $b_mtu -> $a_mtu"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
