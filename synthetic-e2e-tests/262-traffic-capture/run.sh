#!/usr/bin/env bash
# 262 - `teractl traffic capture`: a live pcap generator on any interface, over the management socket.
# Capture ICMP on the router interface while a host pings it, to a file and to stdout, and verify the
# output is a valid Ethernet pcap containing the expected packets; verify the protocol filter EXCLUDES
# non-matching traffic (so the count budget is spent on interesting frames). Full BPF is delegated to a
# `| tcpdump -r -` pipe, which this also exercises.
#
#   gen 10.0.0.10 - e262i 10.0.0.1  teraplane   (capture on e262i via the mgmt socket)
source "$(dirname "$0")/../lib/common.sh"
T=e262
SOCK="$RUNDIR/$T.sock"

section "Topology (one router interface a host can ping)"
nsadd $T-g
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1   # warm ARP

section "capture ICMP to a .pcap file while the host pings the router"
rc "$SOCK" traffic capture -i ${T}i -count 6 -proto icmp -maxwait 8 -o "$RUNDIR/cap.pcap" >/dev/null 2>&1 & CAP=$!
sleep 0.6
innns $T-g ping -c4 -i0.2 -W1 10.0.0.1 >/dev/null 2>&1
wait $CAP 2>/dev/null
[ -s "$RUNDIR/cap.pcap" ] && pass "the capture produced a non-empty pcap file" || fail "no pcap file written"
if tcpdump -nr "$RUNDIR/cap.pcap" >/dev/null 2>&1; then pass "the file is a valid pcap (tcpdump reads it)"; else fail "tcpdump could not read the capture"; fi
NIC=$(tcpdump -nr "$RUNDIR/cap.pcap" 2>/dev/null | grep -c "ICMP")
info "ICMP packets captured: $NIC"
[ "${NIC:-0}" -ge 1 ] && pass "the pcap contains the ICMP echo traffic ($NIC packets)" || fail "no ICMP packets in the capture"
tcpdump -nr "$RUNDIR/cap.pcap" 2>/dev/null | grep -q "10.0.0.10" && pass "captured frames carry the host address 10.0.0.10" || fail "expected host address missing"
# the -proto icmp filter must have excluded everything else
NON=$(tcpdump -nr "$RUNDIR/cap.pcap" 2>/dev/null | grep -vc "ICMP")
[ "${NON:-0}" -eq 0 ] && pass "the -proto icmp filter excluded all non-ICMP frames" || fail "non-ICMP frames leaked past the filter ($NON)"

section "capture to stdout (-o -) yields a valid pcap stream (pipe into tcpdump)"
rc "$SOCK" traffic capture -i ${T}i -count 3 -proto icmp -maxwait 8 -o - >"$RUNDIR/stream.pcap" 2>/dev/null & CAP2=$!
sleep 0.6
innns $T-g ping -c3 -i0.2 -W1 10.0.0.1 >/dev/null 2>&1
wait $CAP2 2>/dev/null
n=$(tcpdump -nr "$RUNDIR/stream.pcap" 2>/dev/null | grep -c "ICMP")
[ "${n:-0}" -ge 1 ] && pass "the -o - stream is a valid pcap consumable by tcpdump ($n ICMP)" || fail "stdout pcap stream invalid or empty"

section "the protocol filter excludes non-matching traffic (no false captures)"
rc "$SOCK" traffic capture -i ${T}i -count 5 -proto udp -maxwait 2 -o "$RUNDIR/udp.pcap" >/dev/null 2>&1 & CAP3=$!
sleep 0.4
innns $T-g ping -c5 -i0.2 -W1 10.0.0.1 >/dev/null 2>&1   # ICMP only; a udp filter must catch nothing
wait $CAP3 2>/dev/null
uc=$(tcpdump -nr "$RUNDIR/udp.pcap" 2>/dev/null | wc -l)
[ "${uc:-0}" -eq 0 ] && pass "a -proto udp capture caught 0 packets under ICMP-only traffic (filter works)" || fail "udp filter captured $uc packets it should not have"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket still healthy after captures" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
