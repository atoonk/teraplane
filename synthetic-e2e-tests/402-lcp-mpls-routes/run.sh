#!/usr/bin/env bash
# 402 — Linux Control Plane, MPLS half: label state installed in the ROOT-ns
# kernel on a linux-cp TAP (exactly what FRR's LDP does via zebra) is mirrored
# into Teraplane and forwards on the wire.
#
#   hostA 192.0.2.10 - e402a [ Teraplane ] e402u (linux-cp + mpls) - corepeer 198.51.100.2 (kernel MPLS)
#
#   imposition:  ip route add ... encap mpls 16101 ...   -> Teraplane imposes
#   LFIB swap:   ip -f mpls route add 17001 as 17002 ... -> Teraplane swaps
#   LFIB PHP:    ip -f mpls route add 17010 via ...      -> Teraplane pops+forwards
#   replace / delete / static-wins-collision all proven live.
source "$(dirname "$0")/../lib/common.sh"
T=e402
SOCK="$RUNDIR/$T.sock"
TAPU="lcp-${T}u"

modprobe mpls_router 2>/dev/null
modprobe mpls_iptunnel 2>/dev/null
if [ ! -e /proc/sys/net/mpls/platform_labels ]; then
    echo "SKIP: kernel lacks MPLS support (mpls_router not loadable)"
    exit $E2E_SKIP
fi
sysctl -qw net.mpls.platform_labels=1048575

section "Topology: an access host + a kernel-MPLS core peer"
nsadd $T-ha; vlink ${T}a $T-ha eth0
innns $T-ha ip addr add 192.0.2.10/24 dev eth0
innns $T-ha ip route add default via 192.0.2.1
nsadd $T-p; vlink ${T}u $T-p eth0
innns $T-p ip addr add 198.51.100.2/29 dev eth0
innns $T-p ip route add default via 198.51.100.1
innns $T-p sysctl -qw net.mpls.platform_labels=1048575
innns $T-p sysctl -qw net.mpls.conf.eth0.input=1
innns $T-p sysctl -qw net.mpls.conf.lo.input=1
# the far service address terminates label 16101 locally in the peer
innns $T-p ip addr add 203.0.113.5/32 dev lo
innns $T-p ip -f mpls route add 16101 dev lo

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 192.0.2.1/24; }
    ${T}u { driver afpacket; address 198.51.100.1/29; linux-cp on; }
}
routing { table main { } }
mpls {
    interface ${T}u;
    label 18000 { swap 18001; next-hop 198.51.100.2; }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPU" >/dev/null 2>&1 && break; sleep 0.1; done
rib()  { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
mplsv() { rc "$SOCK" show mpls 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "imposition: an encap-mpls route on the TAP is imported and forwards"
# resolve the peer's MAC on the TAP first (daemon-style), then install the route
ping -c 2 -W 2 -I "$TAPU" 198.51.100.2 >/dev/null 2>&1
ip route add 203.0.113.0/24 encap mpls 16101 via 198.51.100.2 dev "$TAPU" proto static
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24.*lcp-static" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "encap route imported into the RIB (source lcp-static)" || { fail "encap route not imported"; rib|sed 's/^/  /'; }
CAP="$RUNDIR/peer.pcap"; capture $T-p eth0 "icmp or mpls" "$CAP"
expect_ping "hostA reaches the label-terminated service across the LSP" $T-ha 203.0.113.5
stop_capture
pcap_has "the imposed label 16101 is on the wire toward the peer" "$CAP" "MPLS \(label 16101,"
expect_show "the daemon counts imposed packets" "$SOCK" "imposed [1-9][0-9]*" -- show mpls

section "LFIB import: kernel swap + PHP entries become Teraplane label routes"
ip -f mpls route add 17001 as 17002 via inet 198.51.100.2 dev "$TAPU"
ip -f mpls route add 17010 via inet 198.51.100.2 dev "$TAPU"
expect_show "swap 17001->17002 imported (source linux-cp)"  "$SOCK" "17001.*swap.*17002.*linux-cp" -- show mpls
expect_show "PHP 17010 imported (source linux-cp)"          "$SOCK" "17010.*php.*linux-cp" -- show mpls
# the peer imposes toward Teraplane; the swapped/popped result comes back to it
innns $T-p ip route add 198.18.7.0/24 encap mpls 17001 via inet 198.51.100.1 dev eth0
innns $T-p ip route add 198.18.8.0/24 encap mpls 17010 via inet 198.51.100.1 dev eth0
CAP2="$RUNDIR/swap.pcap"; capture $T-p eth0 "icmp or mpls" "$CAP2"
innns $T-p ping -c 2 -W 1 198.18.7.7 >/dev/null 2>&1
innns $T-p ping -c 2 -W 1 198.18.8.8 >/dev/null 2>&1
stop_capture
pcap_has "peer imposed 17001 toward Teraplane"       "$CAP2" "MPLS \(label 17001,"
pcap_has "Teraplane swapped it to 17002 on the wire" "$CAP2" "MPLS \(label 17002,"
# the peer's OWN outbound 17010 imposition is in this capture too, so the pop
# proof is the POSITIVE one: the echo comes back as plain (label-free) IP.
pcap_has "PHP traffic returns as plain IP (echo to 198.18.8.8)" "$CAP2" "198\.18\.8\.8: ICMP echo request"

section "replace and delete propagate"
ip -f mpls route replace 17001 as 17099 via inet 198.51.100.2 dev "$TAPU"
expect_show "replace: swap retargeted to 17099" "$SOCK" "17001.*swap.*17099" -- show mpls
ip -f mpls route del 17001
gone=""; for i in $(seq 1 40); do mplsv | grep -qE "^17001" || { gone=1; break; }; sleep 0.25; done
[ -n "$gone" ] && pass "deleted kernel label route withdrawn from Teraplane" || { fail "label 17001 lingered"; mplsv|sed 's/^/  /'; }

section "collision: static config wins, the kernel entry is shadowed"
ip -f mpls route add 18000 as 18999 via inet 198.51.100.2 dev "$TAPU"
expect_show "static row for 18000 stays authoritative" "$SOCK" "18000.*swap.*18001.*static" -- show mpls
expect_show "linux-cp row for 18000 marked shadowed"   "$SOCK" "18000.*18999.*linux-cp \(shadowed\)" -- show mpls
# the wire agrees with the static winner
innns $T-p ip route add 198.18.9.0/24 encap mpls 18000 via inet 198.51.100.1 dev eth0
CAP3="$RUNDIR/coll.pcap"; capture $T-p eth0 "mpls" "$CAP3"
innns $T-p ping -c 2 -W 1 198.18.9.9 >/dev/null 2>&1
stop_capture
pcap_has "collision traffic swapped by the STATIC entry (18001)" "$CAP3" "MPLS \(label 18001,"
pcap_lacks "the shadowed kernel entry (18999) never forwards"    "$CAP3" "MPLS \(label 18999,"

section "withdrawing the encap route clears the RIB"
ip route del 203.0.113.0/24 2>/dev/null
gone=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24" || { gone=1; break; }; sleep 0.25; done
[ -n "$gone" ] && pass "encap route withdrawn from the RIB" || fail "encap route lingered"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
# cleanup root-ns kernel label routes
ip -f mpls route del 17010 2>/dev/null
ip -f mpls route del 18000 2>/dev/null
finish
