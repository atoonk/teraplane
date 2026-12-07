#!/usr/bin/env bash
# 127: IPv4 packets with header options (IHL > 5) are forwarded as they came. The router does
# not act on the options: a record-route, timestamp or router-alert packet leaves with the
# bytes it arrived with. Two things are dropped and counted as `ipv4-options`: a loose or
# strict source route (the sender picks the path, which walks around every filter that matches
# on the destination; RFC 7126), and an option list that cannot be walked (a length of 0).
#
# Until afb3724 the fast path took only the 20-byte header and dropped every packet with
# options as `bad-version`, and this lab asserted that.
#
#   hostA 10.0.0.10 ─ e127a teraplane e127b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e127
SOCK="$RUNDIR/$T.sock"
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v n="$1" '$1=="drop" && $2==n {v=$3} END{print v+0}'; }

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
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
expect_ping "warm-up: hostA reaches hostB through the router" $T-a 10.9.0.10
IMAC=$(cat /sys/class/net/${T}a/address)
send() { innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10',options=[$1])/UDP(sport=1,dport=9)/Raw(b'opt'), iface='eth0', count=3, verbose=0)" 2>/dev/null; }
# What reached hostB, decoded with the options (-v prints them).
seen() { tcpdump -n -v -r "$1" 2>/dev/null; }

for opt in "IPOption_RR():record-route:options \(RR" \
	"IPOption_Timestamp():timestamp:options \(timestamp" \
	"IPOption_Router_Alert():router-alert:options \(RA"; do
	obj=${opt%%:*}; rest=${opt#*:}; name=${rest%%:*}; pat=${rest#*:}
	section "an IP packet with the $name option is forwarded with the option intact"
	CAP="$RUNDIR/$name.pcap"; capture $T-b eth0 "udp and dst host 10.9.0.10" "$CAP"
	d0=$(drops ipv4-options); b0=$(drops bad-version)
	send "$obj"
	sleep 0.4; stop_capture
	out=$(seen "$CAP")
	n=$(grep -cE "$pat" <<<"$out")
	if [ "$n" = 3 ]; then pass "all 3 $name packets reached hostB carrying the option"
	else fail "$n of 3 $name packets reached hostB carrying the option: $out"; fi
	d1=$(drops ipv4-options); b1=$(drops bad-version)
	if [ "$d1" = "$d0" ] && [ "$b1" = "$b0" ]; then pass "nothing was counted as ipv4-options or bad-version"
	else fail "drop counters moved for $name: ipv4-options $d0 -> $d1, bad-version $b0 -> $b1"; fi
done

for opt in "IPOption_LSRR(routers=['10.9.0.10']):loose-source-route" \
	"IPOption_SSRR(routers=['10.9.0.10']):strict-source-route" \
	"IPOption(b'\x07\x00\x00\x00'):zero-length-option"; do
	name=${opt#*:}; obj=${opt%:*}
	section "an IP packet with a $name is dropped and counted as ipv4-options"
	CAP="$RUNDIR/$name.pcap"; capture $T-b eth0 "udp and dst host 10.9.0.10" "$CAP"; d0=$(drops ipv4-options)
	send "$obj"
	sleep 0.4; stop_capture
	pcap_lacks "the $name packet did NOT reach hostB" "$CAP" "10\.9\.0\.10"
	d1=$(drops ipv4-options)
	if [ "$((d1 - d0))" = 3 ]; then pass "the 3 $name packets were counted as ipv4-options ($d0 -> $d1)"
	else fail "ipv4-options went $d0 -> $d1 for 3 $name packets"; fi
done

section "a real client: ping with record-route crosses the router and is answered"
# ping -R puts a record-route option on every echo request, and hostB's reply
# carries it back. The router does not add itself to the list.
if out=$(innns $T-a ping -R -c2 -W1 10.9.0.10 2>&1) && grep -q " 0% packet loss" <<<"$out"; then
	pass "ping -R gets both replies"
else fail "ping -R: $out"; fi

section "a plain (no-option) packet on the same path is forwarded"
CAP="$RUNDIR/plain.pcap"; capture $T-b eth0 "udp port 9" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10')/UDP(sport=1,dport=9)/Raw(b'plain'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "a no-option UDP packet IS forwarded to hostB" "$CAP" "10\.0\.0\.10\.1 > 10\.9\.0\.10\.9"
expect_ping "ordinary ping (no options) still works" $T-a 10.9.0.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
