#!/usr/bin/env bash
# 146 — IPv6 fragmentation vs the ACL. `fragment yes` matches EVERY piece of a fragmented datagram:
# the INITIAL fragment (More set) and every LATER fragment (offset > 0), mirroring teraplane's IPv4
# semantics ("MF set or offset != 0"). The initial fragment still carries the L4 header, so a port
# term also classifies it (it is both a fragment AND port-matchable); only later fragments lack
# ports. This pins the v6 fragment behavior on the wire after the v4/v6 `fragment yes` inconsistency
# was fixed (v6 previously matched only non-first fragments and let the initial fragment slip past).
#
#   hostA 2001:db8:a::10 ─ e146a (ingress-acl guard) teraplane e146b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e146
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 2001:db8:a::1/64;
        ingress-acl guard;
    }
    ${T}b {
        driver afpacket;
        address 2001:db8:b::1/64;
    }
}
acl {
    filter guard {
        term no-frags {
            family inet6;
            fragment yes;
            count blk-frag;
            action deny;
        }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1; innns $T-b ping6 -c1 -W1 2001:db8:b::1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "non-fragmented v6 traffic passes (control)"
CAP="$RUNDIR/ok.pcap"; capture $T-b eth0 "ip6 and udp port 9" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/UDP(sport=1,dport=9)/Raw(b'x'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "a whole (unfragmented) v6 packet reaches hostB" "$CAP" "2001:db8:b::10\.9"

section "a NON-INITIAL v6 fragment (no L4 header) is caught by the fragment term"
h1=$(acl_hits "$SOCK" no-frags)
CAP3="$RUNDIR/f2.pcap"; capture $T-b eth0 "ip6" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrFragment(offset=5,m=0,id=0x11,nh=17)/Raw(b'B'*40), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the non-initial v6 fragment did NOT reach hostB" "$CAP3" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(acl_hits "$SOCK" no-frags)" -gt "${h1:-0}" ] && pass "the fragment term counted the non-initial fragment" || fail "fragment term missed the non-initial fragment"

section "the INITIAL v6 fragment (More set, offset 0) is ALSO caught by the fragment term"
h2=$(acl_hits "$SOCK" no-frags)
CAP2="$RUNDIR/f1.pcap"; capture $T-b eth0 "ip6" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrFragment(offset=0,m=1,id=0x11)/UDP(sport=1,dport=9)/Raw(b'A'*40), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the initial fragment did NOT reach hostB (now matched, like IPv4)" "$CAP2" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(acl_hits "$SOCK" no-frags)" -gt "${h2:-0}" ] && pass "the fragment term matched the initial fragment (v4/v6 now consistent)" || fail "fragment term missed the initial fragment"

section "an ATOMIC fragment (offset 0, More clear) is a complete datagram -> NOT a fragment"
h3=$(acl_hits "$SOCK" no-frags)
CAP4="$RUNDIR/atomic.pcap"; capture $T-b eth0 "ip6" "$CAP4"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrFragment(offset=0,m=0,id=0x22)/UDP(sport=1,dport=9)/Raw(b'C'*8), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the atomic fragment IS forwarded (a whole datagram, not a fragment)" "$CAP4" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(acl_hits "$SOCK" no-frags)" -eq "${h3:-0}" ] && pass "the fragment term did NOT match the atomic fragment (matches v4: MF=0, offset=0)" || fail "fragment term wrongly matched an atomic fragment"

section "non-fragmented traffic still passes after the fragment drops"
expect_ping6 "ordinary v6 traffic still flows" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
