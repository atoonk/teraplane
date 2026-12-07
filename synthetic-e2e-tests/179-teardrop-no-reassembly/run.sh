#!/usr/bin/env bash
# 179 — the Teardrop attack (overlapping/malformed IP fragment offsets that crashed 1990s reassembly
# code) cannot hurt teraplane, because a forwarding plane NEVER reassembles. It only ever reads the
# fragment field as a bitmask (is-this-a-fragment / offset==0), never as an index or a length, so
# there is no offset+length arithmetic to overflow. Overlapping, tiny, and huge-offset fragments are
# just forwarded independently; the endpoint host is the one that reassembles (or drops). This pins
# that teraplane is structurally immune to the whole fragment-reassembly attack class.
#
#   hostA 10.0.0.10 ─ e179a teraplane e179b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e179
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "teardrop-style overlapping/malformed fragments are forwarded, not reassembled, no crash"
CAP="$RUNDIR/td.pcap"; capture $T-b eth0 "ip and src 10.0.0.10" "$CAP"
innns $T-a python3 -c "
from scapy.all import *
# classic teardrop: fragment 1 (offset 0, MF) then fragment 2 with an OVERLAPPING offset
f1 = IP(src='10.0.0.10', dst='10.9.0.10', id=42, flags='MF', frag=0, proto=17)/Raw(b'A'*40)
f2 = IP(src='10.0.0.10', dst='10.9.0.10', id=42, flags=0,    frag=2, proto=17)/Raw(b'B'*40)  # overlaps f1
f3 = IP(src='10.0.0.10', dst='10.9.0.10', id=99, flags='MF', frag=6000, proto=17)/Raw(b'C'*8) # huge offset
sendp([Ether(dst='$IMAC')/x for x in (f1,f2,f3)]*20, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.6; stop_capture
n=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "10.0.0.10 > 10.9.0.10")
info "teardrop fragments forwarded to hostB: $n"
[ "$n" -ge 1 ] && pass "the fragments were forwarded independently (teraplane does not reassemble)" || fail "no fragments forwarded"

section "the daemon is unharmed and forwarding is intact"
expect_ping "hostA -> hostB still works after the teardrop flood" $T-a 10.9.0.10
expect_show "the API is responsive" "$SOCK" "generation" -- status
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (teardrop crashed teraplane)"; else pass "panics counter is zero — structurally immune (no reassembly)"; fi
finish
