#!/usr/bin/env bash
# 405 — IPv6 across a label-switched path.
#
# This lab exists because two IPv6 defects shipped in a row while every MPLS
# lab was IPv4-only and every green run said the feature worked:
#
#   1. LDP-learned labels were all typed IPv4, so a learned v6 disposition
#      dropped every packet as mpls-bad-header. Invisible whenever the egress
#      advertises explicit-null (which the how-to does and ldpd does not).
#   2. The fix for (1) made PHP pick its egress node from the payload while the
#      adjacency still came from the next hop, so a v6 packet on a v4 next hop
#      left the box tagged 0x0800 with a mangled header instead of dropping.
#
# Both are wire-visible and neither had an end-to-end test. Every assertion
# here carries an IPv6 packet.
#
#   hostA 2001:db8:a::10 ─ e405a [ Teraplane ] e405u (linux-cp + mpls) ─ peer 2001:db8:c::2
#                                                                        (kernel MPLS)
source "$(dirname "$0")/../lib/common.sh"
T=e405
SOCK="$RUNDIR/$T.sock"
TAPU="lcp-${T}u"

modprobe mpls_router 2>/dev/null
modprobe mpls_iptunnel 2>/dev/null
if [ ! -e /proc/sys/net/mpls/platform_labels ]; then
    echo "SKIP: kernel lacks MPLS support (mpls_router not loadable)"
    exit $E2E_SKIP
fi
sysctl -qw net.mpls.platform_labels=1048575

section "Topology: an IPv6 access host and a kernel-MPLS core peer"
nsadd $T-ha; vlink ${T}a $T-ha eth0
innns $T-ha ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad
innns $T-ha ip -6 route add default via 2001:db8:a::1

nsadd $T-p; vlink ${T}u $T-p eth0
innns $T-p ip -6 addr add 2001:db8:c::2/64 dev eth0 nodad
innns $T-p ip -6 route add default via 2001:db8:c::1
innns $T-p ip addr add 198.51.100.2/29 dev eth0          # v4 too: the cross-family case needs it
innns $T-p ip route add default via 198.51.100.1
innns $T-p sysctl -qw net.mpls.platform_labels=1048575
innns $T-p sysctl -qw net.mpls.conf.eth0.input=1
innns $T-p sysctl -qw net.mpls.conf.lo.input=1
# a v6 service the peer terminates locally out of the LSP
innns $T-p ip -6 addr add 2001:db8:f::5/128 dev lo nodad
innns $T-p ip -f mpls route add 16601 dev lo

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; }
    ${T}u { driver afpacket; address 2001:db8:c::1/64; address 198.51.100.1/29; linux-cp on; }
}
routing { table main { } }
mpls {
    interface ${T}u;
    # a statically configured IPv6 disposition: the family is DECLARED here
    label 16700 { pop; ipv6; }
    # a statically configured IPv6 swap toward a v6 next hop
    label 16710 { swap 16711; next-hop 2001:db8:c::2; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPU" >/dev/null 2>&1 && break; sleep 0.1; done
mplsv() { rc "$SOCK" show mpls 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# resolve both families on the TAP so the kernel routes below have a next hop
ping -c 2 -W 2 -I "$TAPU" 2001:db8:c::2 >/dev/null 2>&1
ping -c 2 -W 2 -I "$TAPU" 198.51.100.2  >/dev/null 2>&1
innns $T-ha ping -6 -c 2 -W 2 2001:db8:a::1 >/dev/null 2>&1

section "IPv6 disposition, family declared in config (pop; ipv6)"
expect_show "the static v6 pop is programmed as ipv6" "$SOCK" "16700 +pop +- +ipv6" -- show mpls
innns $T-p ip -6 route add 2001:db8:a::/64 encap mpls 16700 via inet6 2001:db8:c::1 dev eth0
CAP1="$RUNDIR/static-pop.pcap"; capture $T-p eth0 "ip6 or mpls" "$CAP1"
expect_ping6 "peer reaches hostA through a statically-declared v6 disposition" $T-p 2001:db8:a::10
stop_capture
pcap_has "the peer imposed 16700 toward Teraplane" "$CAP1" "MPLS \(label 16700,"
expect_show "the daemon counts disposed packets" "$SOCK" "disposed [1-9][0-9]*" -- show mpls

section "IPv6 disposition, family NOT declared (the LDP-learned shape)"
# A kernel label route with no next hop egressing the TAP is exactly what zebra
# installs for a local FEC. Neither LDP nor the route states the payload
# family, so Teraplane must read it off the wire. Typed IPv4 by default, every
# packet below is dropped as mpls-bad-header -- defect (1).
ip -f mpls route add 16800 dev "$TAPU"
expect_show "the learned pop reports payload 'any' (read off the wire)" "$SOCK" "16800 +pop +- +any +- +linux-cp" -- show mpls
innns $T-p ip -6 route add 2001:db8:a::/64 encap mpls 16800 via inet6 2001:db8:c::1 dev eth0 metric 50
CAP2="$RUNDIR/learned-pop.pcap"; capture $T-p eth0 "ip6 or mpls" "$CAP2"
expect_ping6 "IPv6 survives a learned disposition with no declared family" $T-p 2001:db8:a::10
stop_capture
pcap_has "the peer imposed 16800 toward Teraplane"                 "$CAP2" "MPLS \(label 16800,"
pcap_has "the reply came back as plain IPv6, label stripped"       "$CAP2" "2001:db8:a::10 > 2001:db8:c::2: ICMP6, echo reply"
innns $T-p ip -6 route del 2001:db8:a::/64 encap mpls 16800 via inet6 2001:db8:c::1 dev eth0 metric 50 2>/dev/null

section "IPv6 imposition: an encap-mpls v6 route is imported and pushes a label"
ip -6 route add 2001:db8:f::/64 encap mpls 16601 via inet6 2001:db8:c::2 dev "$TAPU" proto static
ok=""; for i in $(seq 1 40); do rc "$SOCK" show rib 2>/dev/null | grep -q "2001:db8:f::/64" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "v6 encap route imported into the RIB" || fail "v6 encap route not imported"
CAP3="$RUNDIR/impose.pcap"; capture $T-p eth0 "ip6 or mpls" "$CAP3"
expect_ping6 "hostA reaches the far v6 service across the LSP" $T-ha 2001:db8:f::5
stop_capture
pcap_has "the imposed label 16601 carries IPv6 on the wire" "$CAP3" "MPLS \(label 16601,"
expect_show "the daemon counts imposed packets" "$SOCK" "imposed [1-9][0-9]*" -- show mpls

section "IPv6 transit: swap and PHP toward a v6 next hop"
ip -f mpls route add 16900 as 16901 via inet6 2001:db8:c::2 dev "$TAPU"
ip -f mpls route add 16910 via inet6 2001:db8:c::2 dev "$TAPU"
expect_show "learned v6 swap imported"  "$SOCK" "16900 +swap +16901" -- show mpls
expect_show "learned v6 PHP imported"   "$SOCK" "16910 +php" -- show mpls
innns $T-p ip -6 route add 2001:db8:9::/64 encap mpls 16900 via inet6 2001:db8:c::1 dev eth0
innns $T-p ip -6 route add 2001:db8:8::/64 encap mpls 16910 via inet6 2001:db8:c::1 dev eth0
CAP4="$RUNDIR/transit.pcap"; capture $T-p eth0 "ip6 or mpls" "$CAP4"
innns $T-p ping -6 -c 2 -W 1 2001:db8:9::9 >/dev/null 2>&1
innns $T-p ping -6 -c 2 -W 1 2001:db8:8::8 >/dev/null 2>&1
stop_capture
pcap_has "IPv6 under label 16900 was swapped to 16901 on the wire" "$CAP4" "MPLS \(label 16901,"
pcap_has "IPv6 under the PHP label came back as plain IPv6"        "$CAP4" "2001:db8:8::8: ICMP6, echo request"

section "Cross-family PHP is refused, never mis-encapsulated"
# A label whose next hop is IPv4 while the payload under the bottom label is
# IPv6. The adjacency carries a pre-built L2 header with the EtherType already
# in it, so forwarding here would put IPv6 on the wire tagged 0x0800 (and
# mangle the header if the adjacency were still unresolved) -- defect (2).
# The only safe answer is a counted drop.
BEFORE=$(drops | grep -oE "mpls-bad-header +[0-9]+" | grep -oE "[0-9]+$"); BEFORE=${BEFORE:-0}
ip -f mpls route add 17700 via inet 198.51.100.2 dev "$TAPU"   # v4 next hop
expect_show "the cross-family PHP label is installed" "$SOCK" "17700 +php" -- show mpls
innns $T-p ip -6 route add 2001:db8:7::/64 encap mpls 17700 via inet6 2001:db8:c::1 dev eth0
CAP5="$RUNDIR/crossfamily.pcap"; capture $T-p eth0 "mpls or ip" "$CAP5"
innns $T-p ping -6 -c 3 -W 1 2001:db8:7::7 >/dev/null 2>&1
stop_capture
pcap_has "the peer did impose 17700 toward Teraplane" "$CAP5" "MPLS \(label 17700,"
# The discriminating assertion is the drop REASON, not the wire. Regressing
# this fix makes the v4 adjacency unresolvable for a v6 handoff, so the packet
# still never reaches the wire here -- it just dies as no-route instead of
# being refused on purpose. A "nothing came back out" pcap check would pass
# either way and would be coverage in name only. The wire-level corruption
# itself is pinned deterministically by TestMplsPhpCrossFamilyDrops, which can
# build the resolved-adjacency case directly.
AFTER=$(drops | grep -oE "mpls-bad-header +[0-9]+" | grep -oE "[0-9]+$"); AFTER=${AFTER:-0}
if [ "$AFTER" -gt "$BEFORE" ]; then
    pass "cross-family PHP counted as mpls-bad-header ($BEFORE -> $AFTER)"
else
    fail "cross-family PHP was not counted as a drop ($BEFORE -> $AFTER)"; drops | grep -i mpls | sed 's/^/  /'
fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
ip -6 route del 2001:db8:f::/64 2>/dev/null
for l in 16800 16900 16910 17700; do ip -f mpls route del $l 2>/dev/null; done
finish
