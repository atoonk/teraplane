#!/usr/bin/env bash
# 137 — a tagged frame for a VLAN the router does not terminate is dropped as no-interface, not
# leaked or mis-delivered. teraplane demuxes an 802.1Q trunk by VLAN id to a subinterface; a frame
# tagged for an id with no matching subif has nowhere to land, so it is counted and dropped. This
# proves VLAN demux is closed by default (an unconfigured VLAN is not a backdoor onto the trunk),
# while the configured VLANs keep routing normally.
#
#   hostT eth0.10 10.10.0.10 / eth0.20 10.20.0.10 ─ e137t teraplane (vlan 10, vlan 20 only)
source "$(dirname "$0")/../lib/common.sh"
T=e137
SOCK="$RUNDIR/$T.sock"
noif() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="no-interface"{print $3+0}'; }

section "Topology (a trunk terminating only VLAN 10 and VLAN 20)"
nsadd $T-t
vlink ${T}t $T-t eth0
innns $T-t ip link add link eth0 name eth0.10 type vlan id 10; innns $T-t ip link set eth0.10 up
innns $T-t ip addr add 10.10.0.10/24 dev eth0.10; innns $T-t ip route add default via 10.10.0.1
innns $T-t ip link add link eth0 name eth0.20 type vlan id 20; innns $T-t ip link set eth0.20 up
innns $T-t ip addr add 10.20.0.10/24 dev eth0.20
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}t {
        driver afpacket;
        vlan 10 {
            address 10.10.0.1/24;
        }
        vlan 20 {
            address 10.20.0.1/24;
        }
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-t ping -c1 -W1 10.10.0.1 >/dev/null 2>&1
TMAC=$(cat /sys/class/net/${T}t/address)

section "the configured VLANs route (control)"
expect_ping "VLAN 10 subif answers (10.10.0.1)" $T-t 10.10.0.1
expect_ping "VLAN 20 subif answers (10.20.0.1)" $T-t 10.20.0.1
expect_ping "inter-VLAN routing 10.10.0.10 -> 10.20.0.10 works" $T-t 10.20.0.10

section "a frame tagged for an UNCONFIGURED VLAN (99) is dropped as no-interface"
d0=$(noif)
innns $T-t python3 -c "from scapy.all import *; sendp(Ether(dst='$TMAC')/Dot1Q(vlan=99)/IP(src='10.99.0.10',dst='10.20.0.10')/ICMP()/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
sleep 0.4
d1=$(noif)
info "no-interface drops: ${d0:-0} -> ${d1:-0}"
[ "${d1:-0}" -gt "${d0:-0}" ] && pass "the VLAN-99 frame was dropped as no-interface" || fail "no-interface counter did not increment for the unknown VLAN"

section "an untagged frame on the trunk (no native VLAN) is also not delivered to a subif"
CAP="$RUNDIR/u.pcap"; capture $T-t eth0 "icmp" "$CAP"
innns $T-t python3 -c "from scapy.all import *; sendp(Ether(dst='$TMAC')/IP(src='10.10.0.10',dst='10.20.0.10')/ICMP(id=0x7788)/Raw(b'x'), iface='eth0', count=3, verbose=0)" 2>/dev/null
sleep 0.4; stop_capture
pcap_lacks "the untagged frame drew no routed reply (no native VLAN configured)" "$CAP" "id 0x7788, seq.*, length.*reply|echo reply"

section "the configured VLANs still work after the bad frames"
expect_ping "inter-VLAN routing still works" $T-t 10.20.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
