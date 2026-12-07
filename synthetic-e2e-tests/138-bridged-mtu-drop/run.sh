#!/usr/bin/env bash
# 138 — an over-MTU frame on a BRIDGED path is dropped silently, because L2 has no way to signal
# "too big" back to the sender. This contrasts with the ROUTED path, where an oversize DF packet
# draws an ICMP Frag Needed (PMTUD). Same small egress MTU, two different datapaths, two different
# behaviors - both correct, and worth pinning so nobody expects PMTUD to work through a bridge.
#
#   bridged: hostA 10.0.0.10 ─ e138a (bd) teraplane e138b (bd, mtu 600) ─ hostB 10.0.0.11
#   routed:  hostA ─ e138a  teraplane e138r (mtu 600) ─ hostR 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e138
SOCK="$RUNDIR/$T.sock"

section "Topology (a bridge domain with a small-MTU egress + a routed small-MTU port)"
nsadd $T-a; nsadd $T-b; nsadd $T-r
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
# bd member A (hostA) via a bridge so A and teraplane's bd port share L2
ip link add ${T}bd type veth peer name ${T}bdp; _LINK+=(${T}bd)
ip link set ${T}bdp master ${T}br up; ip link set ${T}bd up
ethtool -K ${T}bd tx off rx off >/dev/null 2>&1; ethtool -K ${T}bdp tx off rx off >/dev/null 2>&1
vlink ${T}pa $T-a eth0; ip link set ${T}pa master ${T}br up
# bd member B (hostB) - the small-MTU bridge egress
vlink ${T}b $T-b eth0
# routed port R - the small-MTU routed egress
vlink ${T}r $T-r eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.0.11/24 dev eth0
innns $T-r ip addr add 10.9.0.10/24 dev eth0; innns $T-r ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}bd {
        driver afpacket;
        bridge-domain bd;
    }
    ${T}b {
        driver afpacket;
        bridge-domain bd;
        mtu 600;
    }
    ${T}pa {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}r {
        driver afpacket;
        address 10.9.0.1/24;
        mtu 600;
    }
}
bridge-domains {
    bd {
    }
}
routing {
    table main {
    }
}
EOF
# NOTE: hostA reaches the bd via the bridge; give the bd an L3 presence through a separate access
# port is unnecessary here - A and B are both bd members, pure L2.
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" 2>/dev/null || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.11 >/dev/null 2>&1   # warm L2 learning A<->B
innns $T-r ping -c1 -W1 10.9.0.1 >/dev/null 2>&1

section "small frames bridge fine (control)"
expect_ping "hostA -> hostB small ping (bridged)" $T-a 10.0.0.11

section "an over-MTU BRIDGED frame is dropped silently (no ICMP back to hostA)"
CAP="$RUNDIR/br.pcap"; capture $T-a eth0 "icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -s 1200 -W2 10.0.0.11 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_lacks "no ICMP Frag Needed came back for the oversize bridged frame" "$CAP" "unreachable - need to frag"
CAPB="$RUNDIR/bh.pcap"; capture $T-b eth0 "icmp" "$CAPB"
innns $T-a ping -c2 -i0.3 -s 1200 -W1 10.0.0.11 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_lacks "the oversize frame did not reach hostB (dropped at the small-MTU bridge egress)" "$CAPB" "1200\|length 120[0-9]"

section "the same over-MTU condition on a ROUTED path DOES draw Frag Needed (PMTUD)"
CAP2="$RUNDIR/rt.pcap"; capture $T-a eth0 "icmp" "$CAP2"
innns $T-a ping -c2 -i0.3 -M do -s 1200 -W2 10.9.0.10 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has "the routed oversize DF packet drew an ICMP Frag Needed" "$CAP2" "unreachable - need to frag"

section "sanity"
expect_ping "small bridged traffic still works" $T-a 10.0.0.11
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
