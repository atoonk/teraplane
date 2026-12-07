#!/usr/bin/env bash
# 265 - `teractl traffic capture` on a BVI (irb unit). A BVI is the L3 gateway of
# a bridge domain; capturing it records the Ethernet frames the BVI routes IN and
# OUT of the domain (a normal Ethernet pcap), not the L2 switching between bridge
# members. So inter-subnet traffic (a bridged host <-> a routed host) is caught,
# but pure intra-bridge traffic (host <-> host in the same domain, which never
# touches the BVI) is not - proving we tap the BVI boundary, not the whole bridge.
#
#   c1 10.5.0.10 (vlan10) - e265a ┐
#   c2 10.5.0.11 (vlan10) - e265b ┴ bd5 - BVI irb.10 10.5.0.1    e265r 10.20.0.1 - r 10.20.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e265
SOCK="$RUNDIR/$T.sock"

vhost() { # <ns> <v4/plen> <gw4>
	local ns="$1"
	innns "$ns" ip link add link eth0 name eth0.10 type vlan id 10
	innns "$ns" ip link set eth0.10 up
	innns "$ns" ip addr add "$2" dev eth0.10
	innns "$ns" ip route add default via "$3"
}

section "Topology (2 bridged VLAN-10 hosts + BVI gateway + 1 routed host)"
nsadd $T-c1; nsadd $T-c2; nsadd $T-r
vlink ${T}a $T-c1 eth0
vlink ${T}b $T-c2 eth0
vlink ${T}r $T-r  eth0
vhost $T-c1 10.5.0.10/24 10.5.0.1
vhost $T-c2 10.5.0.11/24 10.5.0.1
innns $T-r ip addr add 10.20.0.10/24 dev eth0; innns $T-r ip route add default via 10.20.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; vlan 10 { bridge-domain bd5; } }
    ${T}b { driver afpacket; vlan 10 { bridge-domain bd5; } }
    ${T}r { driver afpacket; address 10.20.0.1/24; }
    irb   { unit 10 { address 10.5.0.1/24; } }
}
bridge-domains { bd5 { l3-interface irb.10; mac 02:00:00:00:05:01; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# warm MAC learning + ARP for both the bridged and routed flows
innns $T-c1 ping -c1 -W1 10.20.0.10 >/dev/null 2>&1
innns $T-c1 ping -c1 -W1 10.5.0.11  >/dev/null 2>&1

section "capture irb.10 while a bridged host pings a ROUTED host (crosses the BVI)"
rc "$SOCK" traffic capture -i irb.10 -count 6 -proto icmp -maxwait 8 -o "$RUNDIR/bvi.pcap" >/dev/null 2>&1 & CAP=$!
sleep 0.6
innns $T-c1 ping -c4 -i0.2 -W1 10.20.0.10 >/dev/null 2>&1
wait $CAP 2>/dev/null
[ -s "$RUNDIR/bvi.pcap" ] && pass "the BVI capture produced a non-empty pcap file" || fail "no pcap file written"
if tcpdump -nr "$RUNDIR/bvi.pcap" >/dev/null 2>&1; then pass "the file is a valid Ethernet pcap tcpdump can read"; else fail "tcpdump could not read the BVI capture"; fi
NIC=$(tcpdump -nr "$RUNDIR/bvi.pcap" 2>/dev/null | grep -c "ICMP")
info "inter-subnet ICMP frames captured on irb.10: $NIC"
[ "${NIC:-0}" -ge 1 ] && pass "the pcap holds the routed-through-BVI ICMP ($NIC frames)" || fail "no ICMP captured on the BVI"
tcpdump -nr "$RUNDIR/bvi.pcap" 2>/dev/null | grep -qE "10\.5\.0\.10 > 10\.20\.0\.10|10\.20\.0\.10 > 10\.5\.0\.10" \
    && pass "captured frames carry the inter-subnet hosts (10.5.0.10 <-> 10.20.0.10)" || fail "expected inter-subnet addresses missing"

section "pure intra-bridge traffic (c1 <-> c2) does NOT cross the BVI"
rc "$SOCK" traffic capture -i irb.10 -count 5 -proto icmp -maxwait 2 -o "$RUNDIR/bridged.pcap" >/dev/null 2>&1 & CAP2=$!
sleep 0.4
innns $T-c1 ping -c5 -i0.2 -W1 10.5.0.11 >/dev/null 2>&1   # bridged, never routed
wait $CAP2 2>/dev/null
bc=$(tcpdump -nr "$RUNDIR/bridged.pcap" 2>/dev/null | grep -c "ICMP")
[ "${bc:-0}" -eq 0 ] && pass "0 intra-bridge ICMP frames on the BVI (BVI boundary, not the whole bridge)" || fail "intra-bridge traffic leaked into the BVI capture ($bc)"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket still healthy after the BVI capture" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
