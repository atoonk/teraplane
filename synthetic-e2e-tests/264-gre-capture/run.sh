#!/usr/bin/env bash
# 264 - `teractl traffic capture` on a GRE tunnel interface. Unlike a physical
# interface (which captures L2 frames), a tunnel capture records the tunnel's
# INNER IP packets at decap (ingress) and pre-encap (egress) - a bare-IP pcap
# (LINKTYPE_RAW). Assert we see the inner host addresses and NOT the outer GRE
# underlay, proving we capture the tunnel's logical traffic, not the encap.
#
#   hostA 10.0.0.10 - gA ═══ GRE(key 42) over 192.168.100.0/24 ═══ gB - hostB 10.1.0.10
#                    (capture on gre0 via gA's mgmt socket)
source "$(dirname "$0")/../lib/common.sh"
T=e264
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (two daemons, GRE tunnel over a shared underlay veth)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ha $T-ha eth0
vlink ${T}hb $T-hb eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)

innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-hb ip addr add 10.1.0.10/24 dev eth0; innns $T-hb ip route add default via 10.1.0.1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}ua { driver afpacket; address 192.168.100.1/24; }
    ${T}ha { driver afpacket; address 10.0.0.1/24; }
    gre0   { tunnel { source 192.168.100.1; destination 192.168.100.2; key 42; } }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub { driver afpacket; address 192.168.100.2/24; }
    ${T}hb { driver afpacket; address 10.1.0.1/24; }
    gre0   { tunnel { source 192.168.100.2; destination 192.168.100.1; key 42; } }
}
routing { table main { route 10.0.0.0/24 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }
innns $T-ha ping -c1 -W1 10.1.0.10 >/dev/null 2>&1   # warm tunnel + underlay ARP

section "capture the tunnel's inner packets on gre0 while a host pings across it"
rc "$SA" traffic capture -i gre0 -count 6 -proto icmp -maxwait 8 -o "$RUNDIR/gre.pcap" >/dev/null 2>&1 & CAP=$!
sleep 0.6
innns $T-ha ping -c4 -i0.2 -W1 10.1.0.10 >/dev/null 2>&1
wait $CAP 2>/dev/null
[ -s "$RUNDIR/gre.pcap" ] && pass "the tunnel capture produced a non-empty pcap file" || fail "no pcap file written"
if tcpdump -nr "$RUNDIR/gre.pcap" >/dev/null 2>&1; then pass "the file is a valid (raw-IP) pcap tcpdump can read"; else fail "tcpdump could not read the tunnel capture"; fi

section "the pcap contains the INNER host traffic, not the outer GRE underlay"
NIC=$(tcpdump -nr "$RUNDIR/gre.pcap" 2>/dev/null | grep -c "ICMP")
info "inner ICMP packets captured on gre0: $NIC"
[ "${NIC:-0}" -ge 1 ] && pass "the pcap holds the inner ICMP traffic ($NIC packets)" || fail "no inner ICMP packets captured"
tcpdump -nr "$RUNDIR/gre.pcap" 2>/dev/null | grep -qE "10\.0\.0\.10 > 10\.1\.0\.10|10\.1\.0\.10 > 10\.0\.0\.10" \
    && pass "captured frames carry the inner host addresses (10.0.0.10 <-> 10.1.0.10)" || fail "inner host addresses missing"
# the outer underlay (192.168.100.x / GRE) must NOT appear: this is a tunnel capture
if tcpdump -nr "$RUNDIR/gre.pcap" 2>/dev/null | grep -qE "192\.168\.100\.|GRE"; then
    fail "the outer GRE underlay leaked into the tunnel capture"
else
    pass "the outer GRE underlay (192.168.100.x) is absent - we captured the inner packets only"
fi

section "the -proto icmp filter excluded everything else"
NON=$(tcpdump -nr "$RUNDIR/gre.pcap" 2>/dev/null | grep -vc "ICMP")
[ "${NON:-0}" -eq 0 ] && pass "only ICMP inner packets were captured (filter applied to the inner packet)" || fail "non-ICMP frames leaked past the inner filter ($NON)"

section "healthy"
[ -n "$(rc "$SA" show interfaces 2>/dev/null)" ] && pass "management socket still healthy after the tunnel capture" || fail "management socket broken"
if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi
finish
