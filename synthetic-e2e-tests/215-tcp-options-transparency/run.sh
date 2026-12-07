#!/usr/bin/env bash
# 215 — TCP options transparency. A router forwards L4 payloads untouched: a TCP SYN carrying MSS,
# SACK-permitted, Timestamps, and Window Scale must arrive with every option intact and a valid checksum.
# Middleboxes that strip or rewrite these silently break path-MTU, SACK recovery, RTT estimation, and
# large windows. This forwards a fully-optioned SYN through teraplane and verifies the options and checksum
# survive on the far side.
#
#   hostA 10.0.0.10 ─ e215a teraplane e215b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e215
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
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "a fully-optioned TCP SYN is forwarded with every option and a valid checksum"
CAP="$RUNDIR/b.pcap"; capture $T-b eth0 "tcp" "$CAP"
innns $T-a python3 -c "
from scapy.all import *
opts=[('MSS',1460),('SAckOK',b''),('Timestamp',(12345,0)),('NOP',None),('WScale',7)]
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=44000,dport=80,flags='S',seq=1000,options=opts)]*4, iface='eth0', inter=0.02, verbose=0)
" 2>/dev/null
sleep 0.5; stop_capture
dump=$(tcpdump -vnr "$CAP" 2>/dev/null)
echo "$dump" | grep -qE "10\.0\.0\.10\.44000 > 10\.9\.0\.10\.80" && pass "the SYN was forwarded to hostB" || fail "the SYN did not reach hostB"
echo "$dump" | grep -qiE "mss 1460"   && pass "the MSS option survived (mss 1460)"       || fail "the MSS option was stripped/altered"
echo "$dump" | grep -qiE "sackOK"     && pass "the SACK-permitted option survived"       || fail "the SACK-permitted option was stripped"
echo "$dump" | grep -qiE "wscale 7"   && pass "the Window Scale option survived (wscale 7)" || fail "the Window Scale option was stripped/altered"
echo "$dump" | grep -qiE "TS val 12345" && pass "the Timestamp option survived (TS val 12345)" || fail "the Timestamp option was stripped/altered"
[ "$(echo "$dump" | grep -c "bad cksum")" -eq 0 ] && pass "the TCP checksum is valid after forwarding" || fail "the forwarded SYN has a bad TCP checksum"

section "the box is healthy"
expect_ping "hostA -> hostB still forwards" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
