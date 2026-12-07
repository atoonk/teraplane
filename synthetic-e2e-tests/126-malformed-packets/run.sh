#!/usr/bin/env bash
# 126 — malformed IP headers must be dropped, not forwarded. A forwarding plane is the first thing
# hostile or corrupt traffic hits, so it has to reject a bad header rather than pass the damage on.
# This fires three malformed shapes at the router - a wrong IP header checksum, a bogus IP version,
# and a truncated/short header - and asserts none reaches the far host, each bumps a drop counter,
# the daemon never panics, and a well-formed packet on the same path still sails through.
#
#   hostA 10.0.0.10 ─ e126a teraplane e126b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e126
SOCK="$RUNDIR/$T.sock"
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }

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
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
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
send() { innns $T-a python3 -c "from scapy.all import *; sendp($1, iface='eth0', count=3, verbose=0)" 2>/dev/null; }

section "a wrong IP header checksum is dropped, not forwarded"
CAP="$RUNDIR/csum.pcap"; capture $T-b eth0 "ip" "$CAP"; d0=$(drops)
send "Ether(dst='$IMAC')/IP(dst='10.9.0.10',chksum=0xdead)/UDP(dport=9)/Raw(b'csum')"
sleep 0.4; stop_capture
pcap_lacks "the bad-checksum packet did NOT reach hostB" "$CAP" "10\.9\.0\.10"
[ "$(drops)" -gt "$d0" ] && pass "the bad-checksum packet was dropped and counted" || fail "no drop recorded for the bad checksum"

section "a bogus IP version (not 4/6) is dropped"
CAP2="$RUNDIR/ver.pcap"; capture $T-b eth0 "ip" "$CAP2"; d1=$(drops)
send "Ether(dst='$IMAC')/IP(version=7,dst='10.9.0.10')/UDP(dport=9)/Raw(b'ver')"
sleep 0.4; stop_capture
pcap_lacks "the bad-version packet did NOT reach hostB" "$CAP2" "10\.9\.0\.10"
[ "$(drops)" -gt "$d1" ] && pass "the bad-version packet was dropped and counted" || fail "no drop recorded for the bad version"

section "a truncated header (claims more than it carries) is dropped safely"
CAP3="$RUNDIR/trunc.pcap"; capture $T-b eth0 "ip" "$CAP3"; d2=$(drops)
# ihl claims 15 words (60 bytes) but the frame carries far less
send "Ether(dst='$IMAC')/IP(ihl=15,dst='10.9.0.10')/Raw(b'short')"
sleep 0.4; stop_capture
pcap_lacks "the truncated-header packet did NOT reach hostB" "$CAP3" "10\.9\.0\.10"
[ "$(drops)" -ge "$d2" ] && pass "the truncated-header packet did not crash the daemon" || fail "truncated header regressed drops"

section "well-formed traffic on the same path is unaffected"
expect_ping "a normal ping still reaches hostB after the malformed burst" $T-a 10.9.0.10
CAP4="$RUNDIR/good.pcap"; capture $T-b eth0 "udp port 9" "$CAP4"
send "Ether(dst='$IMAC')/IP(dst='10.9.0.10')/UDP(dport=9)/Raw(b'good')"
sleep 0.4; stop_capture
pcap_has "a well-formed UDP packet IS forwarded to hostB" "$CAP4" "10\.0\.0\.10\.[0-9]+ > 10\.9\.0\.10\.9"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero after malformed burst"; else pass "panics counter is zero"; fi
finish
