#!/usr/bin/env bash
# 157 — PAT resolves a source-port collision. Two inside hosts open a flow to the SAME external
# ip:port using the SAME source port. Behind one masquerade address that's an on-the-wire collision
# (identical 5-tuple after translation), so PAT must allocate a DISTINCT external source port for the
# second flow. The external host then sees two different source ports from the one address, and both
# connections work concurrently. This is the TCP/UDP analogue of the ICMP-id demux (156).
#
#   hA 10.0.0.10 ┐ inside bridge (nat inside) e157i teraplane e157w (nat outside 203.0.113.1) ─ W 203.0.113.2
#   hB 10.0.0.11 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e157
SOCK="$RUNDIR/$T.sock"

section "Topology (two inside hosts, one masquerade address)"
nsadd $T-ha; nsadd $T-hb; nsadd $T-w
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}i type veth peer name ${T}ip; _LINK+=(${T}i)
ip link set ${T}ip master ${T}br up; ip link set ${T}i up
ethtool -K ${T}i tx off rx off >/dev/null 2>&1; ethtool -K ${T}ip tx off rx off >/dev/null 2>&1
i=10; for ns in $T-ha $T-hb; do
	vlink ${T}p$i $ns eth0; ip link set ${T}p$i master ${T}br up
	innns $ns ip addr add 10.0.0.$i/24 dev eth0; innns $ns ip route add default via 10.0.0.1
	i=$((i+1))
done
vlink ${T}w $T-w eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i {
        driver afpacket;
        address 10.0.0.1/24;
        nat inside;
    }
    ${T}w {
        driver afpacket;
        address 203.0.113.1/30;
        nat outside;
    }
}
nat {
    masquerade lan {
        from 10.0.0.0/24;
        to 203.0.113.1;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-ha ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-hb ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
http_server $T-w 203.0.113.2 80 "wan"
IMAC=$(cat /sys/class/net/${T}i/address)

section "both hosts send UDP from the SAME source port 5000; the WAN sees DISTINCT source ports"
CAP="$RUNDIR/w.pcap"; capture $T-w eth0 "udp port 9999" "$CAP"
innns $T-ha python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=5000,dport=9999)/Raw(b'A'), iface='eth0', count=3, verbose=0)" 2>/dev/null
innns $T-hb python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.11',dst='203.0.113.2')/UDP(sport=5000,dport=9999)/Raw(b'B'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
nports=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -oE "203\.0\.113\.1\.[0-9]+ > 203\.0\.113\.2\.9999" | grep -oE "203\.0\.113\.1\.[0-9]+" | sort -u | wc -l)
info "distinct external source ports seen at the WAN from 203.0.113.1: $nports"
pcap_has "both flows egress from the single masquerade address 203.0.113.1" "$CAP" "203\.0\.113\.1\.[0-9]+ > 203\.0\.113\.2\.9999"
[ "${nports:-0}" -ge 2 ] && pass "PAT gave the two same-source-port flows 2 DISTINCT external ports" || fail "expected >=2 distinct external ports, saw ${nports:-0}"

section "both hosts' TCP connections (same local port 5000) succeed concurrently"
innns $T-hb bash -c "curl -s -m5 --local-port 5000 -o /dev/null -w '%{http_code}' http://203.0.113.2/ >$RUNDIR/hb.txt 2>/dev/null" &
HB=$!
innns $T-ha bash -c "curl -s -m5 --local-port 5000 -o /dev/null -w '%{http_code}' http://203.0.113.2/ >$RUNDIR/ha.txt 2>/dev/null"
wait $HB 2>/dev/null
info "hA http: $(cat "$RUNDIR/ha.txt" 2>/dev/null)  hB http: $(cat "$RUNDIR/hb.txt" 2>/dev/null)"
[ "$(cat "$RUNDIR/ha.txt" 2>/dev/null)" = "200" ] && pass "hA reached the WAN (local port 5000)" || fail "hA connection failed"
[ "$(cat "$RUNDIR/hb.txt" 2>/dev/null)" = "200" ] && pass "hB reached the WAN with the SAME local port 5000 (distinct external port)" || fail "hB connection failed (port collision not resolved)"

section "show + sanity"
expect_show "show nat sessions has both inside hosts' flows" "$SOCK" "10.0.0.10|10.0.0.11" -- show nat sessions
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
