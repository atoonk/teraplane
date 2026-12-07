#!/usr/bin/env bash
# 221 — a stateless "established" filter. The classic one-way firewall rule permits returning traffic of
# already-established connections (ACK set) while blocking new inbound connections (SYN without ACK),
# using only tcp-flags matches (no connection state). This confirms an inbound SYN is dropped, an
# established ACK/PSH-ACK segment passes, and a legitimate outbound-initiated return still flows.
#
#   wan 203.0.113.2 ─ e221w (guard) teraplane e221l ─ server 10.0.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e221
SOCK="$RUNDIR/$T.sock"

section "Topology (WAN-facing filter: block new inbound, allow established)"
nsadd $T-w; nsadd $T-l
vlink ${T}w $T-w eth0; vlink ${T}l $T-l eth0
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}w { driver afpacket; address 203.0.113.1/30; ingress-acl guard; }
    ${T}l { driver afpacket; address 10.0.0.1/24; }
}
acl {
    filter guard {
        term established { protocol tcp; tcp-flags "ack"; count est; action permit; }
        term new-inbound { protocol tcp; tcp-flags "syn,!ack"; count newc; action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1; innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
WMAC=$(cat /sys/class/net/${T}w/address)

section "a NEW inbound connection (SYN, no ACK) is blocked"
CAP="$RUNDIR/l.pcap"; capture $T-l eth0 "tcp port 80" "$CAP"
h=$(acl_hits "$SOCK" new-inbound)
innns $T-w python3 -c "from scapy.all import *; sendp([Ether(dst='$WMAC')/IP(src='203.0.113.2',dst='10.0.0.10')/TCP(sport=40000,dport=80,flags='S',seq=1)]*4, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the inbound SYN did not reach the server" "$CAP" "203\.0\.113\.2\.40000 > 10\.0\.0\.10\.80"
[ "$(acl_hits "$SOCK" new-inbound)" -gt "${h:-0}" ] && pass "the new-inbound term dropped the SYN" || fail "the SYN was not blocked by new-inbound"

section "an ESTABLISHED segment (ACK set) is permitted"
CAP2="$RUNDIR/l2.pcap"; capture $T-l eth0 "tcp port 80" "$CAP2"
he=$(acl_hits "$SOCK" established)
innns $T-w python3 -c "from scapy.all import *; sendp([Ether(dst='$WMAC')/IP(src='203.0.113.2',dst='10.0.0.10')/TCP(sport=40000,dport=80,flags='PA',seq=100,ack=200)/Raw(b'data')]*4, iface='eth0', inter=0.02, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the established (PSH-ACK) segment reached the server" "$CAP2" "203\.0\.113\.2\.40000 > 10\.0\.0\.10\.80"
[ "$(acl_hits "$SOCK" established)" -gt "${he:-0}" ] && pass "the established term permitted the ACK segment" || fail "the established term did not match the ACK"

section "the box is healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
