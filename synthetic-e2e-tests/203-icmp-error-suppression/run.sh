#!/usr/bin/env bash
# 203 — RFC 1812 §4.3.2.7 ICMP-error suppression on the wire. When a transit packet's TTL expires at
# teraplane it normally returns a Time Exceeded. But an ICMP error must NOT be generated in reply to another
# ICMP error, for a non-first fragment (the quote would carry no L4 header), or toward a non-unicast
# source. This scenario expires each such packet at teraplane (TTL=1 to a destination one hop beyond) and
# confirms: ordinary UDP and ICMP-echo probes DO draw a Time Exceeded (traceroute keeps working), while
# a non-first fragment, an ICMP-error payload, and a multicast-source packet draw NONE.
#
#   hostA 10.0.0.10 ─ e203a teraplane e203b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e203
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
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

# send a TTL=1 packet (crafted by $1 python expr for the L3/L4) toward 10.9.0.10 and count the
# Time Exceeded (ICMP type 11) that comes back to hostA.
probe() { # <desc> <expect: yes|no> <scapy-payload-after-Ether>
	local desc="$1" expect="$2" payload="$3"
	local CAP="$RUNDIR/te.pcap" ERR="$RUNDIR/te.err"
	: >"$ERR"
	# -U writes each packet through immediately; without it tcpdump buffers and
	# the poll below cannot observe a reply that has already arrived.
	ip netns exec $T-a tcpdump -ln -U -Q in -i eth0 -w "$CAP" "icmp" >/dev/null 2>"$ERR" & local qc=$!
	# Wait until tcpdump is genuinely listening. A fixed 0.3s start-up sleep is
	# what made this scenario "flaky": on a loaded box tcpdump was not yet
	# capturing when scapy fired, so the Time Exceeded that DID come back was
	# never recorded and the assertion read as a missing reply.
	wait_for 10 grep -q "listening on" "$ERR" || info "tcpdump did not announce readiness"
	innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/$payload]*4, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
	# Positive expectation: poll for the reply instead of sleeping a flat 0.5s.
	# Negative expectation: there is nothing to poll for, so the window must
	# elapse -- absence is only established by waiting it out.
	local te='tcpdump -nr "$1" 2>/dev/null | grep -q "time exceeded"'
	if [ "$expect" = yes ]; then
		wait_for 5 sh -c "$te" _ "$CAP"
	else
		sleep 0.5
	fi
	kill $qc 2>/dev/null; wait $qc 2>/dev/null
	local n; n=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "time exceeded")
	if [ "$expect" = yes ]; then
		[ "$n" -ge 1 ] && pass "$desc -> Time Exceeded returned ($n)" || fail "$desc -> expected a Time Exceeded, got none"
	else
		[ "$n" -eq 0 ] && pass "$desc -> correctly SUPPRESSED (no Time Exceeded)" || fail "$desc -> a Time Exceeded leaked ($n)"
	fi
}

section "ordinary probes still draw a Time Exceeded (traceroute keeps working)"
probe "a UDP traceroute probe"  yes "IP(src='10.0.0.10',dst='10.9.0.10',ttl=1)/UDP(sport=44444,dport=33434)/Raw(b'x')"
probe "an ICMP echo probe"      yes "IP(src='10.0.0.10',dst='10.9.0.10',ttl=1)/ICMP(type=8)"

section "packets RFC 1812 forbids replying to draw NONE"
probe "a non-first fragment (no L4 header)" no "IP(src='10.0.0.10',dst='10.9.0.10',ttl=1,proto=6,frag=10)/Raw(b'ABCDEFGH')"
probe "an ICMP error payload"               no "IP(src='10.0.0.10',dst='10.9.0.10',ttl=1)/ICMP(type=3,code=3)/IP(src='10.9.0.10',dst='10.0.0.10')/UDP()"
probe "a multicast-source packet"           no "IP(src='224.0.0.9',dst='10.9.0.10',ttl=1)/UDP(sport=1,dport=2)/Raw(b'x')"

section "the box is healthy"
expect_ping "hostA -> hostB still forwards" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
