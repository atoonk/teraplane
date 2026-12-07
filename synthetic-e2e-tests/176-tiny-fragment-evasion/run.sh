#!/usr/bin/env bash
# 176 — RFC 1858 tiny-fragment ACL evasion (a real bug this suite found, now fixed). A stateless
# `tcp-flags` term reads the TCP flags byte at transport offset 13. An attacker can fragment a SYN so
# the FIRST fragment (offset 0) is only 8 bytes long - the ports, but NOT the flags byte - and put
# the flags in a later fragment. Before the fix teraplane could not read the flags on the first fragment,
# treated the term as "no match", and forwarded it on default-permit; the follow-on fragments also
# forwarded, and the destination host reassembled the exact SYN the ACL was meant to block. The fix:
# a TCP first fragment too short to hold the flags FAILS CLOSED (dropped, counter tiny-fragment) - and
# without the first fragment the datagram can never reassemble. A whole SYN is still denied and a
# non-SYN still passes, so the fix is specific.
#
#   hostA 10.0.0.10 ─ e176a (ingress-acl: deny tcp/22 syn) teraplane e176b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e176
SOCK="$RUNDIR/$T.sock"
tinyf() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="tiny-fragment"{print $3+0}'; }

section "Topology (a stateless 'block inbound TCP SYN to :22' filter)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        ingress-acl guard;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
acl {
    filter guard {
        term no-syn {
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
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a WHOLE SYN to :22 is denied (the term works normally)"
CAP="$RUNDIR/whole.pcap"; capture $T-b eth0 "ip and src 10.0.0.10" "$CAP"
h0=$(acl_hits "$SOCK" no-syn)
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1234,dport=22,flags='S',seq=1), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the whole SYN did not reach hostB" "$CAP" "10\.0\.0\.10"
[ "$(acl_hits "$SOCK" no-syn)" -gt "${h0:-0}" ] && pass "the no-syn term fired on the whole SYN" || fail "the no-syn term did not fire"

section "the TINY-FRAGMENT SYN (flags in a later fragment) now FAILS CLOSED, not evades"
t0=$(tinyf)
CAP2="$RUNDIR/tiny.pcap"; capture $T-b eth0 "ip and src 10.0.0.10" "$CAP2"
innns $T-a python3 -c "
from scapy.all import *
pkt=IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1234,dport=22,flags='S',seq=1)/Raw(b'x'*8)
for f in fragment(pkt, fragsize=8): sendp(Ether(dst='$IMAC')/f, iface='eth0', verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
[ "$(tinyf)" -gt "${t0:-0}" ] && pass "the tiny first fragment was dropped (fail closed, counter tiny-fragment)" || fail "the tiny fragment was NOT failed closed (RFC 1858 evasion still open)"
# the critical FIRST fragment (offset 0, carrying the ports) must not reach hostB; without it the
# datagram cannot reassemble even though the harmless later fragments may still transit.
if tcpdump -n -v -r "$CAP2" 2>/dev/null | grep -qE "10\.0\.0\.10.*length 8\)|offset 0,.*length 8"; then fail "the first fragment reached hostB (evasion)"; else pass "the first fragment did not reach hostB — the blocked SYN cannot reassemble"; fi

section "the fix is specific: normal traffic is unaffected"
# a non-SYN (ACK) to :22 is permitted (flags present, not SYN)
CAP3="$RUNDIR/ack.pcap"; capture $T-b eth0 "tcp and dst port 22" "$CAP3"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1234,dport=22,flags='A',seq=1), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "a non-SYN (ACK) to :22 still passes (flags visible, not SYN)" "$CAP3" "Flags \[\.\]|10\.9\.0\.10\.22"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
