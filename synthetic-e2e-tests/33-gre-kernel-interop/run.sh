#!/usr/bin/env bash
# 33 — GRE interoperability with the Linux kernel. A teraplane GRE tunnel terminates
# against a real kernel GRE endpoint (ip tunnel ... mode gre) in a namespace: a
# host behind teraplane reaches the kernel tunnel's inner address and back. This is a
# real-world interop check (teraplane's GRE header must match RFC 2784 / the kernel).
#
#   hostA 10.0.0.10 ─ e33a teraplane (gre0) ═══ GRE over 192.168.100.0/24 ═══ (kernel gre1) L : inner 10.1.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e33
SOCK="$RUNDIR/$T.sock"

# GRE kernel module must be loadable
modprobe ip_gre 2>/dev/null || true

section "Topology (teraplane on one side, a Linux kernel GRE peer on the other)"
nsadd $T-ha; nsadd $T-l
vlink ${T}a  $T-ha eth0        # hostA behind teraplane
vlink ${T}u  $T-l  ueth        # underlay: root end (teraplane afpacket) <-> netns L (kernel)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
# the kernel GRE peer
innns $T-l ip addr add 192.168.100.2/24 dev ueth
innns $T-l ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64 2>/dev/null
innns $T-l ip addr add 10.1.0.1/24 dev gre1
innns $T-l ip link set gre1 up
innns $T-l ip route add 10.0.0.0/24 dev gre1
innns $T-l sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
    gre0  { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Interop: a host behind teraplane reaches the kernel GRE inner address"
expect_ping "hostA -> 10.1.0.1 (kernel GRE inner) via teraplane's tunnel" $T-ha 10.1.0.1
# and the reverse: the kernel side reaches the host behind teraplane
expect_ping "kernel peer (via gre1) -> hostA 10.0.0.10" $T-l 10.0.0.10

section "On the wire: standard GRE (proto 47) both directions on the underlay"
CAP="$RUNDIR/u.pcap"; capture root ${T}u "proto 47" "$CAP"
_ping $T-ha "" 10.1.0.1 >/dev/null 2>&1
stop_capture
pcap_has "GRE between the two underlay endpoints" "$CAP" "192\.168\.100\.[12] > 192\.168\.100\.[12]: GRE"
pcap_has "the inner host addresses are carried"   "$CAP" "10\.0\.0\.10|10\.1\.0\.1"

section "A short TCP session survives the interop path"
http_server $T-l 10.1.0.1 80 "kernel-gre"
expect_http "hostA -> 10.1.0.1:80 over the interop tunnel" $T-ha "http://10.1.0.1/"

section "show tunnels"
expect_show "teraplane show tunnels lists gre0" "$SOCK" "gre0" -- show tunnels
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
