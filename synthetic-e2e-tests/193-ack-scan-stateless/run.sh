#!/usr/bin/env bash
# 193 — the stateless "established" boundary (nmap ACK-scan / firewalking). A stateful firewall
# permits a TCP ACK only if it belongs to a real, previously-seen connection. teraplane is STATELESS: it
# keeps no connection table, so a term that permits ACKs (an attempt to allow "established" traffic)
# permits ANY ACK - including a forged one with no prior handshake. So a "deny SYN, permit the rest"
# policy blocks new connections but is bypassable by an attacker who simply sets the ACK flag. This
# pins the boundary honestly: real "established-only" filtering needs connection state teraplane does not
# have; a flags-based approximation is forgeable, so pair it with direction/address controls.
#
#   hostA 10.0.0.10 ─ e193a (deny SYN, permit rest) teraplane e193b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e193
SOCK="$RUNDIR/$T.sock"

section "Topology (a stateless 'block new connections' filter: deny SYN, permit the rest)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
acl {
    filter guard {
        term no-new { protocol tcp; destination-port 80; tcp-flags "syn,!ack"; count blk-syn; action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "the deny-SYN part works: a new-connection SYN is blocked"
h0=$(acl_hits "$SOCK" no-new)
CAP="$RUNDIR/syn.pcap"; capture $T-b eth0 "tcp port 80" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=80,flags='S'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_lacks "the new-connection SYN to :80 was blocked" "$CAP" "10\.9\.0\.10\.80"
[ "$(acl_hits "$SOCK" no-new)" -gt "${h0:-0}" ] && pass "the deny-SYN term fired (new connections blocked)" || fail "deny-SYN did not fire"

section "BOUNDARY: a FORGED ACK (no prior handshake) passes — statelessness cannot verify 'established'"
CAP2="$RUNDIR/ack.pcap"; capture $T-b eth0 "tcp port 80" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=80,flags='A',seq=1,ack=1)/Raw(b'firewalk'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_has "a forged ACK (nmap -sA / firewalking) is forwarded — teraplane has no connection state to reject it" "$CAP2" "10\.9\.0\.10\.80"

section "the honest mitigation: to actually stop it, filter by direction/address, not just flags"
# (documented) - a stateless router pairs flag terms with which INTERFACE/prefix may originate
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
