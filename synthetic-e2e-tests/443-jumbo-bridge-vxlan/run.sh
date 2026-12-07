#!/usr/bin/env bash
# 443 — jumbo on the L2 and encap paths. Three shapes, each with 9000-byte packets and each proved on
# the wire, not just by a ping exit code:
#   bridge: two 9216 members + a BVI at 9000; the first jumbo floods (unknown MAC) and the rest are
#           learned-unicast; a routed jumbo enters through the BVI and leaves a routed port.
#   vxlan:  a 9216 underlay carries a 9000-byte overlay frame in ONE 9064-byte VXLAN datagram.
#   mpls:   PE1 imposes a label on a 9000-byte packet (9018-byte frame on the core), P swaps, PE2 pops.
source "$(dirname "$0")/../lib/common.sh"
T=e443

cleanup_shape() { for p in "$@"; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done; for l in "${_LINK[@]}"; do ip link del "$l" 2>/dev/null; done; _LINK=(); }

# ---------------------------------------------------------------------------------------------------
section "bridge: two 9216 members, a BVI at 9000, a routed 9216 port"
SOCK="$RUNDIR/$T-br.sock"
nsadd $T-a; nsadd $T-b; nsadd $T-r
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}r $T-r eth0
for x in a b r; do ip link set ${T}$x mtu 9216; innns $T-$x ip link set eth0 mtu 9216; done
innns $T-a ip addr add 10.100.0.10/24 dev eth0; innns $T-a ip route add default via 10.100.0.1
innns $T-b ip addr add 10.100.0.20/24 dev eth0; innns $T-b ip route add default via 10.100.0.1
innns $T-r ip addr add 10.9.0.10/24 dev eth0;   innns $T-r ip route add default via 10.9.0.1
cat >"$RUNDIR/br.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; bridge-domain bd; mtu 9216; }
    ${T}b { driver afpacket; bridge-domain bd; mtu 9216; }
    ${T}r { driver afpacket; address 10.9.0.1/24; mtu 9216; }
    irb   { unit 10 { address 10.100.0.1/24; mtu 9000; } }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:00:10:01; } }
routing { table main { } }
CONF
start_teraplane "$RUNDIR/br.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
BRPID=$LASTPID
HB=$(innns $T-b cat /sys/class/net/eth0/address)
# a static neighbour on hostA so the first jumbo is the unknown-MAC flood, not an ARP
innns $T-a ip neigh replace 10.100.0.20 lladdr $HB dev eth0
CAPB="$RUNDIR/br-b.pcap"; capture $T-b eth0 "icmp" "$CAPB"
expect_ok "hostA -> hostB 9000-byte DF ping through the bridge (first one floods, then learned)" innns $T-a ping -c3 -i0.2 -W2 -M do -s 8972 10.100.0.20
sleep 0.3; stop_capture
N=$(tcpdump -n -e -r "$CAPB" 2>/dev/null | grep -c "ICMP echo request.*length 8980")
[ "$N" -eq 3 ] && pass "all 3 jumbo requests reached hostB whole (payload 8980)" || fail "$N of 3 jumbo requests at hostB"
expect_ok "hostB -> hostA 9000-byte DF ping" innns $T-b ping -c3 -i0.2 -W2 -M do -s 8972 10.100.0.10
expect_ok "hostA -> BVI address, 9000-byte DF ping (jumbo answered by the BVI)" innns $T-a ping -c3 -i0.2 -W2 -M do -s 8972 10.100.0.1
expect_ok "hostA -> routed port via the BVI, 9000-byte DF ping" innns $T-a ping -c3 -i0.2 -W2 -M do -s 8972 10.9.0.10
expect_ok "hostR -> bridge member via the BVI, 9000-byte DF ping" innns $T-r ping -c3 -i0.2 -W2 -M do -s 8972 10.100.0.20
CAPA="$RUNDIR/br-pmtu.pcap"; capture $T-r eth0 "icmp" "$CAPA"
innns $T-r ping -c2 -i0.3 -W2 -M do -s 9100 10.100.0.20 >/dev/null 2>&1; sleep 0.3; stop_capture
pcap_has "a 9128-byte routed packet into the 9000 BVI draws Frag Needed mtu 9000" "$CAPA" "need to frag \(mtu 9000\)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "bridge: panics nonzero"; else pass "bridge: panics counter is zero"; fi
cleanup_shape "$BRPID"

# ---------------------------------------------------------------------------------------------------
section "vxlan: a 9216 underlay stretches a 9000-byte overlay"
SA="$RUNDIR/$T-va.sock"; SB="$RUNDIR/$T-vb.sock"
nsadd $T-ha; nsadd $T-hb
vlink ${T}fa $T-ha eth0; vlink ${T}fb $T-hb eth0
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua mtu 9216 type veth peer name ${T}ub mtu 9216
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)
for x in fa fb; do ip link set ${T}$x mtu 9000; done
innns $T-ha ip link set eth0 mtu 9000; innns $T-hb ip link set eth0 mtu 9000
innns $T-ha ip addr add 10.100.0.10/24 dev eth0; innns $T-hb ip addr add 10.100.0.20/24 dev eth0
cat >"$RUNDIR/va.conf" <<CONF
system { hostname ${T}-va; }
interfaces {
    ${T}fa { driver afpacket; bridge-domain ov; mtu 9000; }
    ${T}ua { driver afpacket; address 192.168.50.1/24; mtu 9216; }
}
bridge-domains { ov { vxlan { vni 100; local 192.168.50.1; remote 192.168.50.2; } } }
routing { table main { } }
CONF
cat >"$RUNDIR/vb.conf" <<CONF
system { hostname ${T}-vb; }
interfaces {
    ${T}fb { driver afpacket; bridge-domain ov; mtu 9000; }
    ${T}ub { driver afpacket; address 192.168.50.2/24; mtu 9216; }
}
bridge-domains { ov { vxlan { vni 100; local 192.168.50.2; remote 192.168.50.1; } } }
routing { table main { } }
CONF
start_teraplane "$RUNDIR/va.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }; VA=$LASTPID
start_teraplane "$RUNDIR/vb.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }; VB=$LASTPID
innns $T-ha ping -c1 -W1 10.100.0.20 >/dev/null 2>&1
# teraplane transmits with PACKET_QDISC_BYPASS, which skips the sending device's taps: a capture on one
# veth end sees only what ARRIVES there, so each direction is captured on the receiving end.
CAPU="$RUNDIR/vx-b.pcap"; capture root ${T}ub "udp port 4789" "$CAPU"
expect_ok "hostA -> hostB 9000-byte DF ping across the VXLAN" innns $T-ha ping -c3 -i0.2 -W2 -M do -s 8972 10.100.0.20
sleep 0.3; stop_capture
CAPV="$RUNDIR/vx-a.pcap"; capture root ${T}ua "udp port 4789" "$CAPV"
expect_ok "hostB -> hostA 9000-byte DF ping across the VXLAN" innns $T-hb ping -c3 -i0.2 -W2 -M do -s 8972 10.100.0.10
sleep 0.3; stop_capture
NA=$(tcpdump -n -e -r "$CAPU" 2>/dev/null | grep "192.168.50.1.[0-9]* > 192.168.50.2.4789" | grep -c "length 9064:")
NB=$(tcpdump -n -e -r "$CAPV" 2>/dev/null | grep "192.168.50.2.[0-9]* > 192.168.50.1.4789" | grep -c "length 9064:")
info "9064-byte VXLAN frames arriving: at B $NA, at A $NB (3 requests each)"
[ "$NA" -ge 3 ] && [ "$NB" -ge 3 ] && pass "every jumbo crossed as ONE 9064-byte VXLAN frame (9014 inner + 50 encap)" || fail "expected 3 9064-byte VXLAN frames each way, saw A->B $NA, B->A $NB"
for s in "$SA" "$SB"; do if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "vxlan: panics nonzero"; else pass "vxlan: panics counter is zero"; fi; done
cleanup_shape "$VA" "$VB"

# ---------------------------------------------------------------------------------------------------
section "mpls: PE1 - P - PE2 at 9216, a 9000-byte packet is labelled, swapped and popped whole"
S1="$RUNDIR/pe1.sock"; SP="$RUNDIR/p.sock"; S2="$RUNDIR/pe2.sock"
nsadd $T-ma; nsadd $T-mb
vlink ${T}ma $T-ma eth0; vlink ${T}mb $T-mb eth0
ip link set ${T}ma mtu 9216; ip link set ${T}mb mtu 9216
innns $T-ma ip link set eth0 mtu 9216; innns $T-mb ip link set eth0 mtu 9216
for pair in u1a:u1b u2a:u2b; do
    A=${T}${pair%%:*}; B=${T}${pair##*:}
    ip link del "$A" 2>/dev/null
    ip link add "$A" mtu 9216 type veth peer name "$B" mtu 9216
    ip link set "$A" up; ip link set "$B" up
    ethtool -K "$A" tx off rx off >/dev/null 2>&1; ethtool -K "$B" tx off rx off >/dev/null 2>&1
    _LINK+=("$A")
done
innns $T-ma ip addr add 192.0.2.10/24 dev eth0; innns $T-ma ip route add default via 192.0.2.1
innns $T-mb ip addr add 203.0.113.10/24 dev eth0; innns $T-mb ip route add default via 203.0.113.1
cat >"$RUNDIR/pe1.conf" <<CONF
system { hostname ${T}-pe1; }
interfaces {
    ${T}ma  { driver afpacket; address 192.0.2.1/24; mtu 9216; }
    ${T}u1a { driver afpacket; address 198.51.100.1/29; mtu 9216; }
}
routing { table main { route 203.0.113.0/24 { next-hop 198.51.100.2 labels [ 16101 ]; } } }
mpls { interface ${T}u1a; }
CONF
cat >"$RUNDIR/p.conf" <<CONF
system { hostname ${T}-p; }
interfaces {
    ${T}u1b { driver afpacket; address 198.51.100.2/29; mtu 9216; }
    ${T}u2a { driver afpacket; address 198.51.100.9/29; mtu 9216; }
}
routing { table main { } }
mpls {
    interface ${T}u1b;
    interface ${T}u2a;
    label 16101 { swap 16102; next-hop 198.51.100.10; }
    label 16201 { swap 16202; next-hop 198.51.100.1; }
}
CONF
cat >"$RUNDIR/pe2.conf" <<CONF
system { hostname ${T}-pe2; }
interfaces {
    ${T}u2b { driver afpacket; address 198.51.100.10/29; mtu 9216; }
    ${T}mb  { driver afpacket; address 203.0.113.1/24; mtu 9216; }
}
routing { table main { route 192.0.2.0/24 { next-hop 198.51.100.9 labels [ 16201 ]; } } }
mpls { interface ${T}u2b; label 16102 { pop; } }
CONF
# PE1 terminates the return label
sed -i 's|^mpls { interface '"${T}"'u1a; }|mpls { interface '"${T}"'u1a; label 16202 { pop; } }|' "$RUNDIR/pe1.conf"
start_teraplane "$RUNDIR/pe1.conf" "$S1" || { fail "teraplane PE1 start"; finish; exit 1; }; P1=$LASTPID
start_teraplane "$RUNDIR/p.conf"   "$SP" || { fail "teraplane P start";   finish; exit 1; }; PP=$LASTPID
start_teraplane "$RUNDIR/pe2.conf" "$S2" || { fail "teraplane PE2 start"; finish; exit 1; }; P2=$LASTPID
innns $T-ma ping -c1 -W1 203.0.113.10 >/dev/null 2>&1; innns $T-ma ping -c1 -W1 203.0.113.10 >/dev/null 2>&1
CAP1="$RUNDIR/u1b.pcap"; capture root ${T}u1b "mpls" "$CAP1"
CAP2="$RUNDIR/u2b.pcap"; capture root ${T}u2b "mpls" "$CAP2"
expect_ok "hostA -> hostB 9000-byte DF ping over the LSP" innns $T-ma ping -c3 -i0.2 -W2 -M do -s 8972 203.0.113.10
expect_ok "hostB -> hostA 9000-byte DF ping over the return LSP" innns $T-mb ping -c3 -i0.2 -W2 -M do -s 8972 192.0.2.10
sleep 0.3; stop_capture
N1=$(tcpdump -n -e -r "$CAP1" 2>/dev/null | grep "MPLS (label 16101" | grep -c "length 9018:")
N2=$(tcpdump -n -e -r "$CAP2" 2>/dev/null | grep "MPLS (label 16102" | grep -c "length 9018:")
[ "$N1" -ge 3 ] && pass "PE1->P: the imposed jumbo is one 9018-byte labelled frame ($N1)" || fail "PE1->P: $N1 9018-byte label-16101 frames"
[ "$N2" -ge 3 ] && pass "P->PE2: the swapped jumbo is one 9018-byte labelled frame ($N2)" || fail "P->PE2: $N2 9018-byte label-16102 frames"
for s in "$S1" "$SP" "$S2"; do if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "mpls: panics nonzero"; else pass "mpls: panics counter is zero"; fi; done
cleanup_shape "$P1" "$PP" "$P2"
finish
