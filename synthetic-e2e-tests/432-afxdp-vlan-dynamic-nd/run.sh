#!/usr/bin/env bash
# 432 — dynamic neighbour discovery on an AF_XDP 802.1Q subinterface, and the
# NIC offload that silently prevents it.
#
# An AF_XDP socket reads the frame the driver left in the UMEM and nothing else.
# If the NIC lifted the 802.1Q tag into a descriptor first, the tag is gone --
# there is no metadata area, no descriptor bit and no kernel side-channel to
# recover it from. The frame is then classified to the PARENT port, so the
# subinterface's addresses, ACLs and NAT never apply and its neighbours resolve
# under a key nothing looks up. AF_PACKET is immune because the kernel hands the
# tag back out of band and the backend reinserts it.
#
# Found on hardware: eno2 carried VLAN 2154 with a BGP peer; the peer's global
# address sat `incomplete` for ever while its link-local was `reachable`, and
# native IPv6 BGP never left ACTIVE. Nothing dropped, no counter moved, and a
# static neighbour "fixed" it -- which is how it got misread as a neighbour bug.
#
# The lab class that did not exist: {afxdp} x {vlan subinterface} x {DYNAMIC
# resolution} had no occupant in either family. 426 is the closest, and it
# declares static neighbours on both sides deliberately, which removes exactly
# the window this tests. Every other VLAN lab runs driver afpacket.
#
#   teraplane ── e432a (afxdp, vlan 2154, no static neighbour) ═══ veth ═══ PE2 netns
#            2001:db8:2154::2/64 + 172.31.215.2/24        eth0.2154 ::10 / .10
#            e432b (afxdp, NO subinterfaces -- the control)
source "$(dirname "$0")/../lib/common.sh"
T=e432
SOCK="$RUNDIR/$T.sock"
Q=${Q:-1}   # queue count; the suite runs the default, `Q=4 make 432-...` for MQ

command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit "$E2E_SKIP"; }

feat() { ethtool -k "$1" 2>/dev/null | grep -E "^$2:" | awk '{print $2}'; }

section "Topology (AF_XDP trunk + a VLAN-less control port)"
nsadd $T-pe2
ip link del ${T}a 2>/dev/null
ip link add ${T}a numrxqueues $Q numtxqueues $Q type veth \
    peer name eth0 netns $T-pe2 numrxqueues $Q numtxqueues $Q
ip link set ${T}a mtu 1504 up; _LINK+=(${T}a)
innns $T-pe2 ip link set eth0 mtu 1504 up
# veth checksum offload corrupts frames the dataplane builds (lib/common.sh
# says so for vlink). Without this the BGP SYN leaves with a bad checksum and
# the peer drops it, which reads exactly like a resolution failure.
ethtool -K ${T}a tx off rx off >/dev/null 2>&1
innns $T-pe2 ethtool -K eth0 tx off rx off >/dev/null 2>&1
# And the PEER must put the tag in the frame. A VLAN device over a lower device
# advertising tx-vlan-offload leaves it in skb->vlan_tci instead, so the tag
# never reaches the wire at all. That is a veth property, not a product one --
# on a real trunk the tag is always on the wire; the question is only whether
# the RECEIVING NIC strips it, which is what teraplane is being tested for here.
innns $T-pe2 ethtool -K eth0 txvlan off >/dev/null 2>&1

# The control port: AF_XDP, no subinterfaces, must be left untouched.
ip link del ${T}b 2>/dev/null
ip link add ${T}b numrxqueues $Q numtxqueues $Q type veth \
    peer name ${T}bp numrxqueues $Q numtxqueues $Q
ip link set ${T}b up; ip link set ${T}bp up; _LINK+=(${T}b)
ethtool -K ${T}b tx off rx off >/dev/null 2>&1

innns $T-pe2 ip link add link eth0 name eth0.2154 type vlan id 2154
innns $T-pe2 ip link set eth0.2154 mtu 1504 up
innns $T-pe2 ip -6 addr add 2001:db8:2154::10/64 dev eth0.2154 nodad
innns $T-pe2 ip addr add 172.31.215.10/24 dev eth0.2154

BEFORE_A=$(feat ${T}a rx-vlan-offload)
BEFORE_B=$(feat ${T}b rx-vlan-offload)
info "rx-vlan-offload before teraplane: ${T}a=$BEFORE_A  ${T}b=$BEFORE_B  (queues $Q)"

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afxdp; queues $Q; mtu 1504;
        vlan 2154 { address 2001:db8:2154::2/64; address 172.31.215.2/24; mtu 1504; }
    }
    ${T}b { driver afxdp; queues $Q; address 10.99.0.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65010; router-id 10.99.0.1;
        filter any6 { permit ::/0 orlonger; }
        neighbor 2001:db8:2154::10 { peer-as 64501; import any6; export any6; }
    }
}
CONF
cat >"$RUNDIR/bird.conf" <<CONF
router id 10.0.0.10;
protocol device { }
protocol bgp teraplane {
    local as 64501;
    neighbor 2001:db8:2154::2 as 65010;
    ipv6 { import all; export none; };
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "teraplane turned off the RX VLAN offload that would hide the tags"
# This is the fix, observed directly. On a veth the offload is not what strips
# the tag, so this assertion is about the ENFORCEMENT, not about whether the
# lab would otherwise work -- on an ixgbe/mlx5 trunk it is the whole ballgame.
AFTER_A=$(feat ${T}a rx-vlan-offload)
if [ "$BEFORE_A" = "on" ] && [ "$AFTER_A" = "off" ]; then
    pass "rx-vlan-offload on the trunk went on -> off when teraplane bound it"
elif [ "$BEFORE_A" != "on" ]; then
    info "rx-vlan-offload was already $BEFORE_A on ${T}a; nothing to disable"
else
    fail "rx-vlan-offload is still $AFTER_A on ${T}a: a NIC that strips tags would " \
         "silently misclassify every tagged frame to the parent port"
fi
# The control: a port with no subinterfaces has no tag to lose, so its NIC
# settings are none of our business.
AFTER_B=$(feat ${T}b rx-vlan-offload)
[ "$AFTER_B" = "$BEFORE_B" ] && pass "the VLAN-less port was left alone ($AFTER_B)" \
    || fail "teraplane changed rx-vlan-offload on a port with no subinterfaces ($BEFORE_B -> $AFTER_B)"

section "The peer's GLOBAL address resolves dynamically, with no static neighbour"
innns $T-pe2 ping -6 -c1 -W2 2001:db8:2154::2 >/dev/null 2>&1
nbr() { rc "$SOCK" show neighbors 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# The INTERFACE column is the assertion, not just presence: the bug learned the
# neighbour on the parent port, so a bare address grep passes while broken.
onsub6() { nbr | grep -qE "2001:db8:2154::10[[:space:]]+([0-9a-f]{2}:){5}[0-9a-f]{2}[[:space:]]+${T}a\.2154[[:space:]]+reachable"; }
onsub4() { nbr | grep -qE "172\.31\.215\.10[[:space:]]+([0-9a-f]{2}:){5}[0-9a-f]{2}[[:space:]]+${T}a\.2154[[:space:]]+reachable"; }
expect_eventually "IPv6 global neighbour reachable ON THE SUBINTERFACE" 15 onsub6
innns $T-pe2 ping -c1 -W2 172.31.215.2 >/dev/null 2>&1
expect_eventually "IPv4 neighbour reachable ON THE SUBINTERFACE (same untested path)" 15 onsub4
if nbr | grep -qE "2001:db8:2154::10[[:space:]]+([0-9a-f]{2}:){5}[0-9a-f]{2}[[:space:]]+${T}a[[:space:]]"; then
    fail "the neighbour was ALSO learned on the parent port: two entries, one wire"
else
    pass "no duplicate entry on the parent port"
fi

section "Native IPv6 BGP establishes without an operator-supplied MAC"
innns $T-pe2 bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
est() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -q ESTABLISHED; }
if wait_for 40 est; then
    pass "IPv6 BGP ESTABLISHED (the physical symptom was ACTIVE for ever)"
else
    fail "IPv6 BGP never established"
    rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^/  BGP /'
    nbr | sed 's/^/  NBR /'; tail -8 "$RUNDIR/bird.log" 2>/dev/null | sed 's/^/  bird: /'
fi

section "The subinterface, not the parent, is what received the traffic"
ifs() { rc "$SOCK" show interfaces 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
sub_rx=$(ifs | awk -v i="${T}a.2154" '$1==i {print $(NF-4)}')
if [ "${sub_rx:-0}" -gt 0 ] 2>/dev/null; then
    pass "${T}a.2154 counted $sub_rx received packets"
else
    fail "${T}a.2154 received 0 packets while the parent absorbed them (RX-PKTS 0 is the bug's signature)"
    ifs | sed 's/^/  /'
fi

section "No panics"
grep -q "panic" "$RUNDIR/$T.sock.log" && fail "panic in the daemon log" || pass "no panics"

section "The NIC is left as it was found"
# A clean shutdown, not a kill: the restore runs from Port.Close.
kill -TERM "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
for i in $(seq 1 20); do [ "$(feat ${T}a rx-vlan-offload)" = "$BEFORE_A" ] && break; sleep 0.2; done
RESTORED=$(feat ${T}a rx-vlan-offload)
[ "$RESTORED" = "$BEFORE_A" ] && pass "rx-vlan-offload restored to $BEFORE_A on shutdown" \
    || fail "rx-vlan-offload left at $RESTORED, was $BEFORE_A before teraplane started"

finish
