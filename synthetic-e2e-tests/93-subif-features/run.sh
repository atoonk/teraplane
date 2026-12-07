#!/usr/bin/env bash
# 93 — features attach PER SUBINTERFACE, not just per physical port. An ingress ACL on
# VLAN-10's subif filters only VLAN-10 traffic; VLAN-20 (same physical port, no ACL) is
# unaffected. Scenario 45 routed a trunk; this proves the ACL feature binds to the
# subinterface it is configured on.
#
#   hostT ─ e93t (TRUNK: vlan 10 = ACL guard, vlan 20 = no ACL) teraplane e93c ─ hostC 10.30.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e93
SOCK="$RUNDIR/$T.sock"
D=10.30.0.10

section "Topology (802.1Q trunk; ACL only on the VLAN-10 subif)"
nsadd $T-t; nsadd $T-c
vlink ${T}t $T-t eth0; vlink ${T}c $T-c eth0
innns $T-t ip link add link eth0 name eth0.10 type vlan id 10; innns $T-t ip addr add 10.10.0.10/24 dev eth0.10; innns $T-t ip link set eth0.10 up
innns $T-t ip link add link eth0 name eth0.20 type vlan id 20; innns $T-t ip addr add 10.20.0.10/24 dev eth0.20; innns $T-t ip link set eth0.20 up
innns $T-t ip route add 10.30.0.0/24 via 10.10.0.1     # VLAN-10 path to hostC
innns $T-t ip route add 10.30.0.0/24 via 10.20.0.1 metric 200 2>/dev/null
innns $T-c ip addr add 10.30.0.10/24 dev eth0; innns $T-c ip route add default via 10.30.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}t { driver afpacket;
        vlan 10 { address 10.10.0.1/24; ingress-acl guard; }
        vlan 20 { address 10.20.0.1/24; }
    }
    ${T}c { driver afpacket; address 10.30.0.1/24; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-t ping -c1 -W1 -I eth0.10 10.10.0.1 >/dev/null 2>&1; innns $T-t ping -c1 -W1 -I eth0.20 10.20.0.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.30.0.1 >/dev/null 2>&1   # warm teraplane's ARP to hostC
TMAC=$(cat /sys/class/net/${T}t/address)            # teraplane trunk port MAC (subifs share it)
# send an L2 frame tagged for a specific VLAN, straight to teraplane's trunk MAC, so the tag
# (not the host routing table) decides which subif it lands on.
vsend() { innns $T-t python3 -c "from scapy.all import Ether,Dot1Q,IP,TCP,sendp; sendp(Ether(dst='$TMAC')/Dot1Q(vlan=$1)/IP(dst='$D')/TCP(dport=$2,flags='S'), iface='eth0', count=3, verbose=0)" 2>/dev/null; }

section "the ACL on the VLAN-10 subif blocks its traffic"
b=$(acl_hits "$SOCK" no-telnet)
CAP="$RUNDIR/v10.pcap"; capture $T-c eth0 "tcp port 23" "$CAP"
vsend 10 23
sleep 0.3; stop_capture
expect_acl_hit "the VLAN-10 subif ACL fired" "$SOCK" no-telnet "$b"
pcap_lacks "VLAN-10 telnet did NOT reach hostC" "$CAP" "> 10\.30\.0\.10\.23"

section "VLAN-20 (same port, no ACL) is UNAFFECTED — its telnet passes"
h=$(acl_hits "$SOCK" no-telnet)
CAP2="$RUNDIR/v20.pcap"; capture $T-c eth0 "tcp port 23" "$CAP2"
vsend 20 23
sleep 0.3; stop_capture
pcap_has "VLAN-20 telnet DID reach hostC (no ACL on that subif)" "$CAP2" "> 10\.30\.0\.10\.23"
[ "$(acl_hits "$SOCK" no-telnet)" = "$h" ] && pass "the VLAN-10 ACL did not fire for VLAN-20 traffic (per-subif binding)" || fail "the VLAN-10 ACL wrongly matched VLAN-20 traffic"

section "non-telnet traffic on VLAN-10 still passes (default permit)"
CAP3="$RUNDIR/v10ok.pcap"; capture $T-c eth0 "tcp port 80" "$CAP3"
vsend 10 80
sleep 0.3; stop_capture
pcap_has "VLAN-10 :80 reaches hostC" "$CAP3" "> 10\.30\.0\.10\.80"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
