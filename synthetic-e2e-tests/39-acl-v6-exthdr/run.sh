#!/usr/bin/env bash
# 39 — IPv6 extension-header handling in the ACL. A port-based term must parse PAST
# IPv6 extension headers (hop-by-hop, routing, destination-options) to find the L4
# header — otherwise an attacker bypasses a filter by prepending an ext header.
# Also checks that ext-header-bearing traffic to an allowed port still forwards.
#
#   hostA 2001:db8:a::10 ─ e39a (ingress-acl guard) teraplane e39b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e39
SOCK="$RUNDIR/$T.sock"
D=2001:db8:b::10
snd() { innns $T-a python3 -c "from scapy.all import *; $1"; }

section "Topology (IPv6)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; ingress-acl guard; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
}
acl { filter guard {
    term no-telnet { family inet6; protocol tcp; destination-port 23; action deny; }
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b -6 2001:db8:a::10 >/dev/null 2>&1   # warm ND both ways (hostB -> hostA, unfiltered)

section "A plain IPv6 TCP SYN to :23 is blocked"
b=$(acl_hits "$SOCK" no-telnet)
CAP="$RUNDIR/b1.pcap"; capture $T-b eth0 "ip6 and tcp port 23" "$CAP"
snd "send(IPv6(dst='$D')/TCP(dport=23,flags='S'), count=3, verbose=0)"
sleep 0.3; stop_capture
expect_acl_hit "the plain v6 SYN hit no-telnet" "$SOCK" no-telnet "$b"
pcap_lacks "the plain v6 SYN did not reach hostB" "$CAP" "> 2001:db8:b::10\.23"

section "ANTI-EVASION: :23 behind a hop-by-hop ext header is STILL blocked"
b=$(acl_hits "$SOCK" no-telnet)
CAP2="$RUNDIR/b2.pcap"; capture $T-b eth0 "ip6 and tcp port 23" "$CAP2"
snd "send(IPv6(dst='$D')/IPv6ExtHdrHopByHop()/TCP(dport=23,flags='S'), count=3, verbose=0)"
snd "send(IPv6(dst='$D')/IPv6ExtHdrDestOpt()/TCP(dport=23,flags='S'), count=3, verbose=0)"
sleep 0.3; stop_capture
expect_acl_hit "the SYN behind an ext header still hit no-telnet (parsed past it)" "$SOCK" no-telnet "$b"
pcap_lacks "the ext-header SYN did not slip through to hostB:23" "$CAP2" "> 2001:db8:b::10\.23"

section "Ext-header traffic to an ALLOWED port still forwards"
# capture all v6 (a tcp-port BPF filter does not traverse the ext header)
CAP3="$RUNDIR/b3.pcap"; capture $T-b eth0 "ip6" "$CAP3"
snd "send(IPv6(dst='$D')/IPv6ExtHdrHopByHop()/TCP(dport=80,flags='S'), count=4, verbose=0)"
sleep 0.4; stop_capture
pcap_has "an ext-header SYN to an allowed port reaches hostB" "$CAP3" "2001:db8:a::10 > 2001:db8:b::10"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
