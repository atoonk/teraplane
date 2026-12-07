#!/usr/bin/env bash
# 219 — the interface MTU boundary. The largest configurable MTU is 9216 (the jumbo buffer tier, chosen
# from the config at start); a received frame of exactly that size must forward intact (full payload, valid
# checksum), a frame past the egress MTU with DF set gets Fragmentation Needed naming 9216 rather than a
# silent drop or a truncated delivery, and configuring an MTU beyond the bound is REJECTED at validation.
# This pins the working max path, the boundary itself, and the documented cap.
#
#   hostA 10.0.0.10 ─ e219a teraplane e219b ─ hostB 10.9.0.10   (MTU 9216)
source "$(dirname "$0")/../lib/common.sh"
T=e219
SOCK="$RUNDIR/$T.sock"

section "an MTU beyond the largest buffer tier is rejected at validation"
expect_reject_config "mtu 9217 exceeds the dataplane buffer bound" \
'system { hostname e219x; }
interfaces { e219xa { driver afpacket; address 10.0.0.1/24; mtu 9217; } }
routing { table main { } }' \
'out of range|buffer|mtu'

section "Topology (MTU 9216, the maximum)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
for d in ${T}a ${T}b; do ip link set "$d" mtu 9216; done
# hostA's own link is wider than the router's MTU so it can put an over-MTU frame on the wire.
innns $T-a ip link set eth0 mtu 9300; innns $T-b ip link set eth0 mtu 9216
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; mtu 9216; }
    ${T}b { driver afpacket; address 10.9.0.1/24; mtu 9216; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1

section "a near-max frame forwards intact (payload + checksum)"
if innns $T-a ping -c3 -W2 -M do -s 9188 10.9.0.10 >/dev/null 2>&1; then pass "hostA -> hostB with a 9216-byte IP packet (ping -s 9188, DF) round-trips"; else fail "the 9216-byte ping did not round-trip"; fi
IMAC=$(cat /sys/class/net/${T}a/address)
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "udp port 6600" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/UDP(sport=1,dport=6600)/Raw(bytes((i*131+7)&0xff for i in range(9188)))]*3, iface='eth0', inter=0.05, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
# IP total length = 20 (IP) + 8 (UDP) + 9188 (payload) = 9216, the MTU exactly; its presence proves a full-length arrival
arrived=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "10\.0\.0\.10\.1 > 10\.9\.0\.10\.6600")
full=$(tcpdump -vnr "$CAP" 2>/dev/null | grep -c "length 9216")
badc=$(tcpdump -vnr "$CAP" 2>/dev/null | grep -c "bad udp cksum")
info "max-size UDP arrivals: $arrived ; at full length 9216: $full ; bad checksums: $badc"
[ "$arrived" -ge 1 ] && [ "$full" -ge 1 ] && pass "the 9216-byte UDP datagram arrived at full length" || fail "the max-size UDP datagram was truncated (arrived=$arrived full=$full)"
[ "$badc" -eq 0 ] && pass "the max-size UDP checksum is valid after forwarding" || fail "the max-size datagram has a bad checksum"

section "one byte over the egress MTU (9217, DF set) is refused with Fragmentation Needed naming 9216"
CAPA="$RUNDIR/a.pcap"; capture $T-a eth0 "icmp" "$CAPA"; CAPA_PID=$_CAP_PID
CAPB="$RUNDIR/b2.pcap"; capture $T-b eth0 "udp port 6601" "$CAPB"
innns $T-a python3 -c "from scapy.all import *; sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10',flags='DF')/UDP(sport=1,dport=6601)/Raw(b'x'*9189)]*3, iface='eth0', inter=0.05, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture; kill "$CAPA_PID" 2>/dev/null; wait "$CAPA_PID" 2>/dev/null
pcap_has "hostA receives ICMP Fragmentation Needed with mtu 9216" "$CAPA" "unreachable - need to frag \(mtu 9216\)"
pcap_lacks "the 9217-byte datagram never reaches hostB (not truncated through)" "$CAPB" "6601"
if rc "$SOCK" show interfaces 2>/dev/null | grep -qiE "oversize.*[1-9]"; then fail "an oversize drop was counted: a frame the tier should carry did not fit"; else pass "no oversize drops on either port"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
