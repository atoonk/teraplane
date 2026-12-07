#!/usr/bin/env bash
# 124 — martian sources and source-address spoofing. Two different things:
#
#   - A source that can never be a real sender (0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4,
#     255.255.255.255) is dropped at ip4-input on every interface, with or without an ACL, and
#     counted as `martian-source`. That check runs before the ingress ACL, so an ACL term for one
#     of those ranges never sees a packet.
#   - A source that is a real address but not the sender's (here: the destination's own address)
#     is forwarded. There is no reverse-path check (uRPF); the supported mitigation is an ingress
#     anti-spoof ACL, which drops and counts it while legitimate traffic on the same port passes.
#
# (Until the martian check this lab pinned the opposite default: all five sources were forwarded
# through the unfiltered port.)
#
#   hostA 10.0.0.10 ─ e124a (no ACL)        ┐
#   hostC 10.1.0.10 ─ e124c (anti-spoof ACL) ┼ teraplane e124b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e124
SOCK="$RUNDIR/$T.sock"
MARTIANS="127.0.0.1 0.0.0.0 224.0.0.5 255.255.255.255"
SPOOF=10.9.0.10   # a real address, not the sender's
drops() { rc "$SOCK" show counters 2>/dev/null | awk -v n="$1" '$1=="drop" && $2==n {v=$3} END{print v+0}'; }
# send <ns> <router-mac> <source> <dport>: two UDP datagrams to hostB with that source
send() { innns "$1" python3 -c "from scapy.all import *; sendp(Ether(dst='$2')/IP(src='$3',dst='10.9.0.10')/UDP(sport=1111,dport=$4)/Raw(b'x'), iface='eth0', count=2, verbose=0)" 2>/dev/null; }

section "Topology (an unfiltered port and an anti-spoof port, both routing to hostB)"
nsadd $T-a; nsadd $T-c; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}c $T-c eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-c ip addr add 10.1.0.10/24 dev eth0; innns $T-c ip route add default via 10.1.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}c { driver afpacket; address 10.1.0.1/24; ingress-acl anti-spoof; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
acl {
    filter anti-spoof {
        term loopback { source 127.0.0.0/8;        count blk-loopback; action deny; }
        term thisnet  { source 0.0.0.0/8;          count blk-thisnet;  action deny; }
        term mcast    { source 224.0.0.0/4;        count blk-mcast;    action deny; }
        term bcast    { source 255.255.255.255/32; count blk-bcast;    action deny; }
        term ownaddr  { source 10.9.0.0/24;        count blk-ownaddr;  action deny; }
        default-action permit;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-c ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
AMAC=$(cat /sys/class/net/${T}a/address); CMAC=$(cat /sys/class/net/${T}c/address)

section "unfiltered port: martian sources are dropped at input, a spoofed real address is forwarded"
before=$(drops martian-source)
CAP="$RUNDIR/nofilter.pcap"; capture $T-b eth0 "udp port 9101" "$CAP"
for s in $MARTIANS $SPOOF; do send $T-a "$AMAC" "$s" 9101; done
sleep 0.5; stop_capture
after=$(drops martian-source)
info "martian-source: $before -> $after"
[ $((after - before)) -eq 8 ] && pass "the four martian sources were dropped and counted as martian-source (8 packets)" \
    || fail "martian-source counted $((after - before)) of 8 packets"
for s in $MARTIANS; do pcap_lacks "source $s did not reach hostB" "$CAP" "IP ${s//./\\.}\.1111 >"; done
pcap_has "the spoofed real source $SPOOF was forwarded (no reverse-path check)" "$CAP" "IP ${SPOOF//./\\.}\.1111 > 10\.9\.0\.10\.9101"

section "anti-spoof ACL port: the spoofed real address is dropped by the ACL; martians never reach it"
before=$(drops martian-source)
CAP2="$RUNDIR/filtered.pcap"; capture $T-b eth0 "udp port 9102" "$CAP2"
for s in $MARTIANS $SPOOF; do send $T-c "$CMAC" "$s" 9102; done
sleep 0.5; stop_capture
after=$(drops martian-source)
pcap_lacks "nothing with a bad source reached hostB through the anti-spoof port" "$CAP2" "9102"
[ "$(acl_hits "$SOCK" ownaddr)" -eq 2 ] && pass "the destination-owned-source term counted both packets" || fail "ownaddr term hits: $(acl_hits "$SOCK" ownaddr), want 2"
[ $((after - before)) -eq 8 ] && pass "the martians were counted as martian-source here too (8 packets)" \
    || fail "martian-source counted $((after - before)) of 8 packets on the ACL port"
for t in loopback thisnet mcast bcast; do
	[ "$(acl_hits "$SOCK" $t)" -eq 0 ] && pass "ACL term $t saw nothing (the input check runs first)" || fail "ACL term $t counted $(acl_hits "$SOCK" $t) hits"
done

section "legitimate traffic on the anti-spoof port is unaffected"
expect_ping "hostC (legit 10.1.0.10 source) still reaches hostB" $T-c 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
