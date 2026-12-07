#!/usr/bin/env bash
# 401 — MPLS interoperability against the LINUX KERNEL's own MPLS
# implementation: a kernel netns is the P router between two Teraplane PEs.
#
#   hostA - PE1(teraplane) - [linux kernel P] - PE2(teraplane) - hostB
#
#   forward: PE1 imposes 16101 -> kernel LFIB swaps to 16102 -> PE2 pops
#   return:  PE2 imposes 16201 -> kernel PHPs (pop, no out-label) -> PE1
#            receives plain IP
#   extra:   the KERNEL imposes (encap mpls) toward PE2, which pops it —
#            kernel imposition against Teraplane disposition.
#
# Every direction is proven on the wire with tcpdump. Skips when the host
# kernel has no MPLS support (mpls_router / mpls_iptunnel modules).
source "$(dirname "$0")/../lib/common.sh"
T=e401
S1="$RUNDIR/pe1.sock"; S2="$RUNDIR/pe2.sock"

modprobe mpls_router 2>/dev/null
modprobe mpls_iptunnel 2>/dev/null
if [ ! -e /proc/sys/net/mpls/platform_labels ]; then
    echo "SKIP: kernel lacks MPLS support (mpls_router not loadable)"
    exit $E2E_SKIP
fi

section "Topology (two Teraplane PEs, one Linux kernel P)"
nsadd $T-ha; nsadd $T-hb; nsadd $T-p
vlink ${T}a $T-ha eth0            # hostA <-> PE1 access
vlink ${T}b $T-hb eth0            # hostB <-> PE2 access
vlink ${T}u1 $T-p eth0            # PE1 <-> kernel P
vlink ${T}u2 $T-p eth1            # PE2 <-> kernel P

innns $T-ha ip addr add 192.0.2.10/24 dev eth0
innns $T-ha ip route add default via 192.0.2.1
innns $T-hb ip addr add 203.0.113.10/24 dev eth0
innns $T-hb ip route add default via 203.0.113.1

# the kernel P: addresses, MPLS input, and its LFIB
innns $T-p ip addr add 198.51.100.2/29 dev eth0
innns $T-p ip addr add 198.51.100.9/29 dev eth1
innns $T-p sysctl -qw net.ipv4.ip_forward=1
innns $T-p sysctl -qw net.mpls.platform_labels=1048575
innns $T-p sysctl -qw net.mpls.conf.eth0.input=1
innns $T-p sysctl -qw net.mpls.conf.eth1.input=1
innns $T-p ip -f mpls route add 16101 as 16102 via inet 198.51.100.10 dev eth1
innns $T-p ip -f mpls route add 16201 via inet 198.51.100.1 dev eth0   # PHP: pop, forward as IP
# kernel-side imposition: the P itself labels traffic for hostB's prefix
innns $T-p ip route add 203.0.113.0/24 encap mpls 16102 via inet 198.51.100.10 dev eth1

cat >"$RUNDIR/pe1.conf" <<EOF
system { hostname ${T}-pe1; }
interfaces {
    ${T}a  { driver afpacket; address 192.0.2.1/24; }
    ${T}u1 { driver afpacket; address 198.51.100.1/29; }
}
routing { table main {
    route 203.0.113.0/24 { next-hop 198.51.100.2 labels [ 16101 ]; }
} }
mpls { interface ${T}u1; }
EOF
cat >"$RUNDIR/pe2.conf" <<EOF
system { hostname ${T}-pe2; }
interfaces {
    ${T}u2 { driver afpacket; address 198.51.100.10/29; }
    ${T}b  { driver afpacket; address 203.0.113.1/24; }
}
routing { table main {
    route 192.0.2.0/24 { next-hop 198.51.100.9 labels [ 16201 ]; }
} }
mpls {
    interface ${T}u2;
    label 16102 { pop; }
}
EOF
start_teraplane "$RUNDIR/pe1.conf" "$S1" || { fail "teraplane PE1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/pe2.conf" "$S2" || { fail "teraplane PE2 start"; finish; exit 1; }

section "End-to-end across the kernel-switched LSP"
expect_ping "hostA -> hostB (Teraplane impose, kernel swap, Teraplane pop)" $T-ha 203.0.113.10
expect_ping "hostB -> hostA (Teraplane impose, kernel PHP)"                 $T-hb 192.0.2.10

section "On-wire proof"
CAP1="$RUNDIR/p-in.pcap"; capture $T-p eth0 "mpls" "$CAP1" # kernel P's PE1-side
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "PE1 -> kernel carries label 16101" "$CAP1" "MPLS \(label 16101,"

CAP2="$RUNDIR/pe2-in.pcap"; capture root ${T}u2 "mpls" "$CAP2" # PE2's end: sees kernel -> PE2
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "kernel -> PE2 carries the swapped label 16102" "$CAP2" "MPLS \(label 16102,"

CAP3="$RUNDIR/pe1-in.pcap"; capture root ${T}u1 "icmp or mpls" "$CAP3" # PE1's end: kernel -> PE1
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "kernel PHP return is plain IP toward PE1"  "$CAP3" "192\.0\.2\.10: ICMP echo reply"
pcap_lacks "kernel PHP return carries no label"       "$CAP3" "MPLS \(label 16201"

section "Kernel imposition -> Teraplane disposition"
# the kernel P pings hostB directly: its own encap route labels the packet
expect_ping "kernel-labelled traffic pops at PE2 and reaches hostB" $T-p 203.0.113.10

section "Counters agree"
expect_show "PE1 imposed"  "$S1" "imposed [1-9][0-9]*" -- show mpls
expect_show "PE2 disposed" "$S2" "disposed [1-9][0-9]*" -- show mpls
if rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "PE1 panics nonzero"; else pass "PE1 panics counter is zero"; fi

finish
