#!/usr/bin/env bash
# 178 — the IPv6 twin of the RFC 1858 tiny-fragment evasion (fixed in the same change as 176). On
# IPv6 the transport header sits after a Fragment extension header; an attacker can make the first
# fragment carry only 8 bytes of TCP (ports, no flags) and put the flags in a later fragment. teraplane
# now fails closed on a TCP first fragment too short to hold the flags (counter tiny-fragment), so a
# v6 `tcp-flags` deny cannot be bypassed by fragmentation either. A whole v6 SYN is still denied.
#
#   hostA 2001:db8:a::10 ─ e178a (deny tcp/22 syn) teraplane e178b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e178
SOCK="$RUNDIR/$T.sock"
tinyf() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="tiny-fragment"{print $3+0}'; }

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
        term no-syn {
            family inet6;
            protocol tcp;
            destination-port 22;
            tcp-flags "syn,!ack";
            count blk-syn;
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

section "a WHOLE v6 SYN to :22 is denied"
h0=$(acl_hits "$SOCK" no-syn)
CAP="$RUNDIR/whole.pcap"; capture $T-b eth0 "ip6" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/TCP(sport=1234,dport=22,flags='S'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the whole v6 SYN did not reach hostB" "$CAP" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(acl_hits "$SOCK" no-syn)" -gt "${h0:-0}" ] && pass "the no-syn term fired on the whole v6 SYN" || fail "no-syn did not fire"

section "the v6 TINY-FRAGMENT SYN (flags in a later fragment) FAILS CLOSED"
t0=$(tinyf)
CAP2="$RUNDIR/tiny.pcap"; capture $T-b eth0 "ip6 and dst 2001:db8:b::10" "$CAP2"
# first fragment: Fragment header (nh=TCP, offset 0, M=1) + only 8 bytes of TCP (ports + seq, no flags)
innns $T-a python3 -c "
from scapy.all import *
import struct
l4 = struct.pack('!HHI', 1234, 22, 1)   # sport, dport, seq — 8 bytes, no flags byte
pkt = Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/IPv6ExtHdrFragment(offset=0,m=1,id=0x1858,nh=6)/Raw(l4)
sendp(pkt, iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
[ "$(tinyf)" -gt "${t0:-0}" ] && pass "the v6 tiny first fragment was dropped (fail closed, tiny-fragment)" || fail "the v6 tiny fragment was NOT failed closed"
pcap_lacks "the v6 tiny first fragment did not reach hostB (SYN cannot reassemble)" "$CAP2" "2001:db8:a::10 > 2001:db8:b::10"

section "the fix is specific: a whole non-SYN and ordinary traffic pass"
CAP3="$RUNDIR/ack.pcap"; capture $T-b eth0 "ip6 and dst 2001:db8:b::10" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/TCP(sport=1234,dport=22,flags='A'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "a whole v6 non-SYN (ACK) to :22 still passes" "$CAP3" "2001:db8:a::10\.1234 > 2001:db8:b::10\.22"
expect_ping6 "ordinary v6 forwarding still works" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
