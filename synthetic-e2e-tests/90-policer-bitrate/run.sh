#!/usr/bin/env bash
# 90 — bit-rate policing (the default Mbps mode; scenarios 21/62 used packet-rate). A
# policer with a small Mbps cap sheds a high-bandwidth flow of LARGE packets, and a burst
# within the burst-bucket allowance passes. This is the byte-rate meter, distinct from the
# pps meter that a small-packet flood needs.
#
#   hostA 10.0.0.10 ─ e90a (ingress-acl guard) teraplane e90b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e90
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
policers { bw { rate-limit 2m; burst 8k; } }
acl { filter guard { term capped { protocol udp; destination-port 9999; action rate-limit bw; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1

recv_after() { # count large-udp packets reaching hostB while a burst is sent
	ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/v.pcap" "udp and dst port 9999" >/dev/null 2>&1 & local q=$!
	sleep 0.4; innns $T-a python3 -c "from scapy.all import IP,UDP,Raw,send
send([IP(dst='$D')/UDP(sport=1000,dport=9999)/Raw(load='x'*1400) for _ in range($1)], verbose=0)" 2>/dev/null; sleep 0.4
	kill $q 2>/dev/null; wait $q 2>/dev/null
	tcpdump -n -r "$RUNDIR/v.pcap" 2>/dev/null | grep -c "9999"
}
polex() { rc "$SOCK" show policers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '/bw/{print $NF}'; }

section "show policers reports a bit-rate cap"
expect_show "show policers lists the bw policer" "$SOCK" "bw" -- show policers
expect_show "the cap is a Mbps rate (not pps)"  "$SOCK" "2m|2M|2000000|Mbps|bps" -- show policers

section "a high-bandwidth flood of LARGE packets is shed by the byte-rate cap"
r=$(recv_after 120)   # 120 x 1400B ~= 1.3 Mbit in a burst; well over 2 Mbps sustained
info "received $r of 120 large packets; policer exceed=$(polex)"
[ "${r:-0}" -ge 1 ] && [ "${r:-999}" -lt 120 ] && pass "some large packets conformed, the excess bytes were policed ($r of 120)" || fail "byte-rate policing off ($r of 120)"
[ "$(polex)" -gt 0 ] 2>/dev/null && pass "the policer's exceed counter is nonzero (bytes shed)" || fail "policer did not shed ($(polex))"

section "unrelated (unmatched) traffic is not policed"
CAP="$RUNDIR/ok.pcap"; capture $T-b eth0 "udp and dst port 8888" "$CAP"
innns $T-a python3 -c "from scapy.all import IP,UDP,Raw,send
send([IP(dst='$D')/UDP(sport=1000,dport=8888)/Raw(load='x'*1400) for _ in range(30)], verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
n=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c 8888)
[ "${n:-0}" -ge 25 ] && pass "traffic to an uncapped port passes unpoliced ($n of 30)" || fail "uncapped traffic was dropped ($n of 30)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
