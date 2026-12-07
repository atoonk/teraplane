#!/usr/bin/env bash
# 155 — header-field transparency across a routed hop. A router must change exactly what forwarding
# requires and leave the rest byte-for-byte: teraplane decrements the TTL (v4) / hop-limit (v6) and fixes
# the header checksum, and touches NOTHING else. This checks, on the far side, that the ECN bits, the
# Don't-Fragment flag, and the IP identification survive an IPv4 hop unchanged, and that the IPv6
# Traffic Class (incl. ECN) and Flow Label survive an IPv6 hop unchanged - while the TTL/hop-limit
# did go down by one. ECN transparency matters: a router that clobbers it breaks congestion control.
#
#   hostA ─ e155a teraplane e155b ─ hostB 10.9.0.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e155
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8:a::1/64;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
        address 2001:db8:b::1/64;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.9.0.10 >/dev/null 2>&1; innns $T-a ping6 -c1 -W1 2001:db8:b::10 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

section "IPv4: TTL decremented, ECN + DF + IP-ID preserved"
innns $T-b python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=3,count=1,filter='udp port 7100')
for p in pk:
    if IP in p:
        df = 'DF' if p[IP].flags & 2 else '-'
        print('TTL=%d ECN=0x%02x ID=0x%04x DF=%s' % (p[IP].ttl, p[IP].tos & 0x03, p[IP].id, df))" >"$RUNDIR/v4.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IP(dst='10.9.0.10',ttl=64,tos=0x03,flags='DF',id=0xBEEF)/UDP(sport=1,dport=7100)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
info "v4 far side: $(cat "$RUNDIR/v4.txt")"
grep -q "TTL=63" "$RUNDIR/v4.txt" && pass "TTL was decremented 64 -> 63" || fail "TTL not decremented ($(cat "$RUNDIR/v4.txt"))"
grep -q "ECN=0x03" "$RUNDIR/v4.txt" && pass "the ECN bits (CE) were preserved" || fail "ECN not preserved"
grep -q "ID=0xbeef" "$RUNDIR/v4.txt" && pass "the IP identification 0xbeef was preserved" || fail "IP-ID not preserved"
grep -q "DF=DF" "$RUNDIR/v4.txt" && pass "the Don't-Fragment flag was preserved" || fail "DF flag not preserved"

section "IPv6: hop-limit decremented, Traffic Class (ECN) + Flow Label preserved"
innns $T-b python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=3,count=1,filter='ip6 and udp port 7101')
for p in pk:
    if IPv6 in p:
        print('HLIM=%d TC=0x%02x FL=0x%05x' % (p[IPv6].hlim, p[IPv6].tc, p[IPv6].fl))" >"$RUNDIR/v6.txt" 2>/dev/null & SN=$!
sleep 0.6
innns $T-a python3 -c "from scapy.all import *; sendp(Ether(dst='$IMAC')/IPv6(dst='2001:db8:b::10',hlim=64,tc=0x03,fl=0x12345)/UDP(sport=1,dport=7101)/Raw(b'x'), iface='eth0', count=4, verbose=0)" 2>/dev/null
wait $SN 2>/dev/null
info "v6 far side: $(cat "$RUNDIR/v6.txt")"
grep -q "HLIM=63" "$RUNDIR/v6.txt" && pass "hop-limit was decremented 64 -> 63" || fail "hop-limit not decremented ($(cat "$RUNDIR/v6.txt"))"
grep -q "TC=0x03" "$RUNDIR/v6.txt" && pass "the Traffic Class (ECN) was preserved" || fail "Traffic Class not preserved"
grep -q "FL=0x12345" "$RUNDIR/v6.txt" && pass "the Flow Label was preserved" || fail "Flow Label not preserved"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
