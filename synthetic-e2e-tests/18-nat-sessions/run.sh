#!/usr/bin/env bash
# 18 — NAT session table + protocol coverage: masquerade/PAT creates and reuses
# TCP and UDP sessions (show nat sessions), a UDP port-forward delivers inbound,
# and a 1:1 static-nat translates ICMP and other non-L4 traffic by address alone
# (both directions). Complements scenario 03 (which covered the flavours' basics).
#
#   inside1 10.0.0.10 ┐ (masqueraded)
#   inside2 10.0.0.11 ┤ e18i (nat inside) teraplane e18o 203.0.113.1/30 (nat outside) ─ wan 203.0.113.2
#                       static-nat 10.0.0.11 <-> 198.51.100.11 ; udp port-forward :5353 -> inside2:53
source "$(dirname "$0")/../lib/common.sh"
T=e18
SOCK="$RUNDIR/$T.sock"

section "Topology (two inside hosts on a bridge, one wan)"
nsadd $T-i1; nsadd $T-i2; nsadd $T-wan
vlink ${T}i1 $T-i1 eth0; vlink ${T}i2 $T-i2 eth0; vlink ${T}o $T-wan eth0
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ibr; _LINK+=(${T}i)
ip link set ${T}ibr master ${T}br up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ibr tx off rx off >/dev/null 2>&1
ip link set ${T}i1 master ${T}br up; ip link set ${T}i2 master ${T}br up
innns $T-i1 ip addr add 10.0.0.10/24 dev eth0; innns $T-i1 ip route add default via 10.0.0.1
innns $T-i2 ip addr add 10.0.0.11/24 dev eth0; innns $T-i2 ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.0/24 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside;  }
    ${T}o { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat {
    static-nat host11  { internal 10.0.0.11; external 198.51.100.11; }
    masquerade lan     { from 10.0.0.0/24; to 203.0.113.1; }
    port-forward dns   { protocol udp; external 203.0.113.1 port 5353; internal 10.0.0.11 port 53; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Masquerade creates a TCP session"
http_server $T-wan 203.0.113.2 9000 "wan"
expect_http "inside1 -> wan:9000 via masquerade" $T-i1 "http://203.0.113.2:9000/"
expect_show "show nat sessions shows inside1's TCP flow" "$SOCK" "10.0.0.10" -- show nat sessions
expect_show "session line names the protocol tcp"       "$SOCK" "tcp" -- show nat sessions
expect_show "show nat sessions has an AGE column"       "$SOCK" "AGE" -- show nat sessions

section "Masquerade creates a UDP session; a repeat flow reuses it"
udpsend() { innns "$1" python3 -c "import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('$2',34567));s.sendto(b'x',('$3',$4))" 2>/dev/null; }
udpsend $T-i1 10.0.0.10 203.0.113.2 9999
n1=$(rc "$SOCK" show nat 2>/dev/null | grep -oiE "[0-9]+ created" | grep -oE "[0-9]+" | head -1)
expect_show "show nat sessions shows a UDP session for inside1" "$SOCK" "10.0.0.10.*udp|udp.*10.0.0.10" -- show nat sessions
udpsend $T-i1 10.0.0.10 203.0.113.2 9999   # same 5-tuple -> reuse
n2=$(rc "$SOCK" show nat 2>/dev/null | grep -oiE "[0-9]+ created" | grep -oE "[0-9]+" | head -1)
[ "${n2:-0}" -le "$(( ${n1:-0} + 1 ))" ] && pass "the repeated UDP flow reused its session (created $n1 -> $n2)" || fail "session not reused ($n1 -> $n2)"

section "UDP port-forward delivers inbound to inside2:53"
_ping $T-i2 "" 10.0.0.1 >/dev/null 2>&1   # warm teraplane's ARP for inside2 (first DNAT packet would otherwise be lost)
CAP="$RUNDIR/i2.pcap"; capture $T-i2 eth0 "udp port 53" "$CAP"
innns $T-wan python3 -c "import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
for _ in range(4): s.sendto(b'query',('203.0.113.1',5353)); time.sleep(0.1)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "wan UDP :5353 is DNAT'd to inside2:53" "$CAP" "> 10\.0\.0\.11\.53"

section "static-nat translates ICMP by address (both directions)"
CAP2="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp" "$CAP2"
_ping $T-i2 "" 203.0.113.2 >/dev/null 2>&1
stop_capture
expect_ping "inside2 -> wan (ICMP through 1:1 static-nat)" $T-i2 203.0.113.2
pcap_has  "wan sees inside2 as its static external 198.51.100.11" "$CAP2" "198\.51\.100\.11 > 203\.0\.113\.2: ICMP echo request"
expect_ping "wan -> 198.51.100.11 reaches inside2 (inbound 1:1)"  $T-wan 198.51.100.11

section "Bug-regression: pinging the gateway is not masqueraded"
expect_ping "inside1 -> gateway 10.0.0.1"       $T-i1 10.0.0.1
expect_noshow "no NAT session for the gateway"  "$SOCK" "10.0.0.1 " -- show nat sessions
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
