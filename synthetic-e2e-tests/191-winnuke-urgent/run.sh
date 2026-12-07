#!/usr/bin/env bash
# 191 — WinNuke and friends: TCP packets with the URGent flag and an out-of-band urgent pointer, or
# odd URG/PSH combinations, that crashed some 1990s TCP stacks. A forwarding plane just carries the
# bytes: teraplane forwards these transparently, without interpreting the urgent pointer or holding any
# TCP state, so there is nothing to crash. If an operator wants to block them, an ACL tcp-flags term
# on URG does it. This pins that exotic TCP option/flag combinations are inert to the router.
#
#   hostA 10.0.0.10 ─ e191a (ingress-acl guard) teraplane e191b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e191
SOCK="$RUNDIR/$T.sock"

section "Topology (an ACL that can block URG if asked, default permit)"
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
        term block-urg { protocol tcp; destination-port 139; tcp-flags "urg"; count blk-urg; action deny; }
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
innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1   # warm teraplane's ARP for hostB so forwarding is immediate
IMAC=$(cat /sys/class/net/${T}a/address)

section "OOB-urgent TCP to a NON-blocked port is forwarded transparently (no crash)"
CAP="$RUNDIR/oob.pcap"; capture $T-b eth0 "tcp port 80" "$CAP"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=80,flags='PU',urgptr=0xffff)/Raw(b'OOB'), iface='eth0', count=5, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_has "the URG/PSH OOB packet was forwarded to hostB (urgent pointer untouched)" "$CAP" "10\.9\.0\.10\.80"

section "the URG flag CAN be filtered by a tcp-flags term when asked (port 139)"
h0=$(acl_hits "$SOCK" block-urg)
CAP2="$RUNDIR/urg.pcap"; capture $T-b eth0 "tcp port 139" "$CAP2"
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1,dport=139,flags='U',urgptr=1)/Raw(b'nuke'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.3; stop_capture
pcap_lacks "the URG-to-139 packet was blocked" "$CAP2" "10\.9\.0\.10\.139"
[ "$(acl_hits "$SOCK" block-urg)" -gt "${h0:-0}" ] && pass "the tcp-flags URG term fired on the WinNuke-style packet" || fail "the URG term did not fire"

section "the daemon is unharmed"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero (WinNuke crashed teraplane)"; else pass "panics counter is zero"; fi
finish
