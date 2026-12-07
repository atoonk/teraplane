#!/usr/bin/env bash
# 36 — NAT of fragmented traffic. A fragmented datagram is translated so the far
# end can still reassemble it: the first fragment carries the L4 header (translated
# by port for masquerade), non-first fragments have no L4 header and are translated
# by ADDRESS only. Validated for a 1:1 static-nat (large ping, both ways) and for
# masquerade (a fragmented UDP, source rewritten on every fragment).
#
#   inside1 10.0.0.10 (masq) ┐ e36i (nat inside) teraplane e36o 203.0.113.1/30 (nat outside) ─ wan 203.0.113.2
#   inside2 10.0.0.11 (static-nat 198.51.100.11) ┘
source "$(dirname "$0")/../lib/common.sh"
T=e36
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
    static-nat host11 { internal 10.0.0.11; external 198.51.100.11; }
    masquerade lan    { from 10.0.0.0/24; to 203.0.113.1; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-wan "" 10.0.0.11 >/dev/null 2>&1   # warm teraplane's neighbor for inside2

section "1:1 static-nat: a fragmenting large ping works both ways"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp" "$CAP"
OUT=$(innns $T-i2 ping -c2 -i0.3 -W2 -s 2000 203.0.113.2 2>&1)
stop_capture
echo "$OUT" | grep -qE "2 received|1 received" && pass "inside2 -> wan large ping (fragmented) succeeds through static-nat" || fail "fragmented ping failed: $(echo "$OUT"|tail -2)"
pcap_has "wan sees fragments from the static external 198.51.100.11" "$CAP" "198\.51\.100\.11 > 203\.0\.113\.2"

section "masquerade: a fragmented UDP has its source rewritten on every fragment"
CAP2="$RUNDIR/wan2.pcap"; capture $T-wan eth0 "" "$CAP2"
innns $T-i1 python3 -c "from scapy.all import *
send(fragment(IP(dst='203.0.113.2')/UDP(sport=40000,dport=9999)/Raw(b'F'*1600), fragsize=500), verbose=0)"
sleep 0.4; stop_capture
pcap_has  "the fragmented UDP arrives masqueraded as 203.0.113.1" "$CAP2" "203\.0\.113\.1 > 203\.0\.113\.2"
pcap_lacks "no inside private source leaks on any fragment"       "$CAP2" "10\.0\.0\.10 >"

section "show nat + counters"
expect_show "show nat sessions reflects the masqueraded flow" "$SOCK" "10.0.0.10" -- show nat sessions
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
