#!/usr/bin/env bash
# 76 — static-nat (1:1) is bidirectional. Outbound, an inside host's source is rewritten
# to its external address; INBOUND, the outside world reaches that host by its external
# address (destination rewritten back to the private one). ICMP is translated too, and
# several independent 1:1 mappings coexist. Scenario 03 checked outbound source selection;
# this proves the inbound direction and multiple mappings.
#
#   inside1 10.0.0.10 <-> 198.51.100.10 ,  inside2 10.0.0.11 <-> 198.51.100.11
#   inside ─ e76i (nat inside) teraplane e76o (nat outside) ─ wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e76
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-in1; nsadd $T-in2; nsadd $T-wan
# inside segment (two hosts on a bridge to one teraplane inside port)
ip link add ${T}ibr type bridge 2>/dev/null; _LINK+=(${T}ibr); ip link set ${T}ibr up
ip link set ${T}ibr type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ibrp; _LINK+=(${T}i)
ip link set ${T}ibrp master ${T}ibr up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ibrp tx off rx off >/dev/null 2>&1
for pair in "in1:10" "in2:11"; do
	ns=${pair%%:*}; h=${pair##*:}
	vlink ${T}$ns $T-$ns eth0; ip link set ${T}$ns master ${T}ibr up
	innns $T-$ns ip addr add 10.0.0.$h/24 dev eth0; innns $T-$ns ip route add default via 10.0.0.1
done
vlink ${T}o $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside; }
    ${T}o { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    static-nat host10 { internal 10.0.0.10; external 198.51.100.10; }
    static-nat host11 { internal 10.0.0.11; external 198.51.100.11; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for h in in1 in2; do innns $T-$h ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; done
innns $T-wan ping -c1 -W1 203.0.113.1 >/dev/null 2>&1

section "OUTBOUND: an inside host's source is rewritten to its external address"
CAP="$RUNDIR/out.pcap"; capture $T-wan eth0 "icmp" "$CAP"
innns $T-in1 ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the wan sees inside1 as 198.51.100.10 (SNAT)"      "$CAP" "198\.51\.100\.10 > 203\.0\.113\.2"
pcap_lacks "the private source never appears on the wan"     "$CAP" "10\.0\.0\.10 >"

section "INBOUND: the outside reaches inside1 by its external address (DNAT)"
expect_ping "wan -> 198.51.100.10 reaches inside1 (1:1 inbound)" $T-wan 198.51.100.10
# and the reply is seen coming FROM the external address
CAP2="$RUNDIR/in.pcap"; capture $T-wan eth0 "icmp and host 198.51.100.10" "$CAP2"
innns $T-wan ping -c2 -i0.3 -W2 198.51.100.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the reply is sourced from the external address 198.51.100.10" "$CAP2" "198\.51\.100\.10 > 203\.0\.113\.2"

section "the SECOND mapping is independent"
expect_ping "wan -> 198.51.100.11 reaches inside2" $T-wan 198.51.100.11
CAP3="$RUNDIR/out2.pcap"; capture $T-wan eth0 "icmp" "$CAP3"
innns $T-in2 ping -c2 -i0.3 -W2 203.0.113.2 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "inside2 egresses as 198.51.100.11" "$CAP3" "198\.51\.100\.11 > 203\.0\.113\.2"

section "an unmapped external address is not reachable inbound"
expect_noping "wan -> 198.51.100.99 (no mapping) is unreachable" $T-wan 198.51.100.99

section "show nat lists both static mappings"
expect_show "show nat has host10" "$SOCK" "host10|198.51.100.10" -- show nat
expect_show "show nat has host11" "$SOCK" "host11|198.51.100.11" -- show nat
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
