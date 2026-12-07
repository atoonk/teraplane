#!/usr/bin/env bash
# 212 — ECN (RFC 3168) preservation across NAT and routing. The two low bits of the IPv4 ToS byte carry
# ECN (ECT/CE); a router or NAT must forward them UNCHANGED - clobbering CE would hide congestion, and
# resetting ECT would disable end-to-end ECN. Because NAT rewrites the IP header (and its checksum), this
# is exactly where the ToS byte can get accidentally zeroed. This masquerades UDP datagrams carrying
# several DSCP+ECN combinations and confirms the full ToS byte survives on the WAN side.
#
#   inside 10.0.0.10 ─ e212l (nat inside) teraplane e212w (nat outside) ─ outside 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e212
SOCK="$RUNDIR/$T.sock"

section "Topology (a masquerading edge)"
nsadd $T-l; nsadd $T-w
vlink ${T}l $T-l eth0; vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-l ping -c1 -W1 203.0.113.2 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}l/address)

section "each DSCP+ECN combination survives the masquerade unchanged"
# tcpdump renders the ToS byte without leading zeros and appends the ECN keyword, so match per value.
# fields: tos|description|tcpdump-match-pattern
specs=(
	"0xb8|DSCP-EF, no ECN|tos 0xb8"
	"0x02|ECT(0)|ECT\\(0\\)"
	"0x01|ECT(1)|ECT\\(1\\)"
	"0x03|CE (congestion)|0x3,CE"
	"0xbb|DSCP-EF + CE|tos 0xbb"
)
for spec in "${specs[@]}"; do
	IFS='|' read -r tos desc pat <<<"$spec"
	CAP="$RUNDIR/tos$tos.pcap"; capture $T-w eth0 "udp port 6000" "$CAP"
	innns $T-l python3 -c "from scapy.all import *; sendp([Ether(dst='$LMAC')/IP(src='10.0.0.10',dst='203.0.113.2',tos=$tos)/UDP(sport=4000,dport=6000)/Raw(b'ecn')]*4, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
	sleep 0.4; stop_capture
	seen=$(tcpdump -vnr "$CAP" 2>/dev/null | grep -cE "$pat")
	arrived=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "203\.0\.113\.1\..* > 203\.0\.113\.2\.6000")
	if [ "$arrived" -ge 1 ] && [ "$seen" -ge 1 ]; then pass "ToS $tos ($desc) preserved through NAT"; else fail "ToS $tos ($desc) NOT preserved (arrived=$arrived seen=$seen)"; fi
done

section "the edge is healthy"
expect_ping "inside -> outside still forwards" $T-l 203.0.113.2
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
