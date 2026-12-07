#!/usr/bin/env bash
# 263 - capturing on a BOND. A bond has no single physical port; `traffic capture -i bond0` resolves it to
# its member ports and captures whichever member a frame landed on. Bring up a bond into a Linux bridge
# with a host beyond it, capture ICMP on the bond while the host pings its gateway, and confirm the pcap
# holds the echo traffic. Proves native bond capture (the virtual-interface capture the user asked for).
#
#   host 10.0.9.10 - (bridge) - m0/m1 - bond0 10.0.9.1  teraplane   (capture -i bond0)
source "$(dirname "$0")/../lib/common.sh"
T=e263
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology (bond0 over two members into a Linux bridge; a host beyond)"
nsadd $T-h
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0; ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1   # warm ARP

section "capture on the bond catches traffic on whichever member it arrived"
rc "$SOCK" traffic capture -i bond0 -count 8 -proto icmp -maxwait 8 -o "$RUNDIR/bond.pcap" >/dev/null 2>&1 & CAP=$!
sleep 0.6
innns $T-h ping -c5 -i0.2 -W1 10.0.9.1 >/dev/null 2>&1
wait $CAP 2>/dev/null
[ -s "$RUNDIR/bond.pcap" ] && pass "capturing -i bond0 produced a non-empty pcap" || fail "no pcap from bond capture"
if tcpdump -nr "$RUNDIR/bond.pcap" >/dev/null 2>&1; then pass "the bond capture is a valid pcap"; else fail "tcpdump could not read the bond capture"; fi
NIC=$(tcpdump -nr "$RUNDIR/bond.pcap" 2>/dev/null | grep -c "ICMP")
info "ICMP packets captured on bond0: $NIC"
[ "${NIC:-0}" -ge 1 ] && pass "the bond pcap contains the ICMP echo traffic ($NIC packets)" || fail "no ICMP captured on the bond"
tcpdump -nr "$RUNDIR/bond.pcap" 2>/dev/null | grep -q "10.0.9.10" && pass "captured frames carry the host address (RX on a member)" || fail "host address missing from bond capture"

section "capturing a loopback/tunnel is rejected (physical + bond only in v1)"
out=$(rc "$SOCK" traffic capture -i bond0xyz -count 1 2>&1)   # nonexistent -> clean error, not a crash
echo "$out" | grep -qiE "no interface|not|error" && pass "a bad interface name is rejected cleanly" || fail "bad interface not handled ($out)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
