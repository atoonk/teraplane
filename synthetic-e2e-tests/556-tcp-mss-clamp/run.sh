#!/usr/bin/env bash
# 556 — TCP MSS clamping. On a WAN with a 1492-byte MTU (PPPoE) a SYN that still offers 1460 sets up
# connections whose full-size segments do not fit, and path MTU discovery does not always save them.
# `tcp-mss mtu` on the WAN lowers the MSS option of every SYN and SYN-ACK that is routed through that
# interface, in either direction, to MTU less the IP and TCP headers: 1452 in IPv4, 1432 in IPv6. The TCP
# checksum has to stay valid, a smaller MSS is never raised, a segment that is not a SYN is not touched,
# and `tcp-mss <n>` set (and deleted) by a live commit takes effect on the next SYN.
#
#   hostA 10.0.0.10 / 2001:db8:a::10 ─ e556a teraplane e556b (mtu 1492, tcp-mss mtu) ─ hostB 10.9.0.10 / 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e556
SOCK="$RUNDIR/$T.sock"

section "Topology (a dual-stack path, the WAN side at mtu 1492)"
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
        mtu 1492;
        tcp-mss mtu;
        address 10.9.0.1/24;
        address 2001:db8:b::1/64;
    }
}
routing {
    table main { }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1; innns $T-b ping6 -c1 -W1 2001:db8:b::1 >/dev/null 2>&1
AMAC=$(cat /sys/class/net/${T}a/address); BMAC=$(cat /sys/class/net/${T}b/address)

# syn <from-ns> <sniff-ns> <router-mac> <family 4|6> <dst> <dport> <mss> [flags]
# Sends three segments with an MSS option from one host and prints what the other one captured:
# "MSS <value> CSUM ok|bad", the TCP checksum being recomputed from the captured packet.
syn() {
    local from=$1 on=$2 mac=$3 fam=$4 dst=$5 dport=$6 mss=$7 flags=${8:-S} out="$RUNDIR/cap.$6.txt" ip=IP
    [ "$fam" = 6 ] && ip=IPv6
    innns "$on" python3 -c "
from scapy.all import *
pk=sniff(iface='eth0',timeout=4,count=1,filter='tcp and dst port $dport')
for p in pk:
    q=p[$ip].copy(); c=q[TCP].chksum; del q[TCP].chksum
    ok=($ip(bytes(q))[TCP].chksum==c)
    m=[v for k,v in p[TCP].options if k=='MSS']
    print('MSS %s CSUM %s' % (m[0] if m else 'none', 'ok' if ok else 'bad'))" >"$out" 2>/dev/null & local sn=$!
    sleep 0.8
    innns "$from" python3 -c "from scapy.all import *; sendp(Ether(dst='$mac')/$ip(dst='$dst')/TCP(sport=40000,dport=$dport,flags='$flags',options=[('MSS',$mss)]), iface='eth0', count=3, verbose=0)" 2>/dev/null
    wait $sn 2>/dev/null
    cat "$out"
}
# expect <description> <got> <want>
expect() { [ "$2" = "$3" ] && pass "$1 ($2)" || fail "$1: got '$2', want '$3'"; }

section "IPv4, LAN to WAN: the SYN leaves by the WAN with the MSS lowered to 1452"
expect "far side sees" "$(syn $T-a $T-b $AMAC 4 10.9.0.10 8001 1460)" "MSS 1452 CSUM ok"

section "IPv4, WAN to LAN: the SYN enters by the WAN and is lowered as well"
expect "far side sees" "$(syn $T-b $T-a $BMAC 4 10.0.0.10 8002 1460)" "MSS 1452 CSUM ok"

section "IPv6, LAN to WAN: 1432"
expect "far side sees" "$(syn $T-a $T-b $AMAC 6 2001:db8:b::10 8003 1440)" "MSS 1432 CSUM ok"

section "IPv6, WAN to LAN: 1432"
expect "far side sees" "$(syn $T-b $T-a $BMAC 6 2001:db8:a::10 8004 1440)" "MSS 1432 CSUM ok"

section "a smaller MSS is never raised, and a SYN-ACK is clamped like a SYN"
expect "MSS 1200 passes unchanged" "$(syn $T-a $T-b $AMAC 4 10.9.0.10 8005 1200)" "MSS 1200 CSUM ok"
expect "SYN-ACK (flags SA)" "$(syn $T-a $T-b $AMAC 4 10.9.0.10 8006 1460 SA)" "MSS 1452 CSUM ok"

section "a segment that is not a SYN is not touched"
expect "ACK carrying an MSS option" "$(syn $T-a $T-b $AMAC 4 10.9.0.10 8007 1460 A)" "MSS 1460 CSUM ok"

section "a fixed value set by a live commit applies to the next SYN, in both families"
rc "$SOCK" set interfaces ${T}b tcp-mss 1400 >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "tcp-mss-1400" 2>&1)
case "$out" in *"omplete"*|*"ommitted"*) pass "the commit applied tcp-mss 1400";; *) fail "commit rejected: $(echo "$out" | head -2 | tr '\n' ' ')";; esac
expect "IPv4 LAN to WAN" "$(syn $T-a $T-b $AMAC 4 10.9.0.10 8008 1460)" "MSS 1400 CSUM ok"
expect "IPv6 WAN to LAN" "$(syn $T-b $T-a $BMAC 6 2001:db8:a::10 8009 1440)" "MSS 1400 CSUM ok"

section "deleting it live stops the clamp"
rc "$SOCK" delete interfaces ${T}b tcp-mss >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "tcp-mss-off" 2>&1)
case "$out" in *"omplete"*|*"ommitted"*) pass "the commit removed tcp-mss";; *) fail "commit rejected: $(echo "$out" | head -2 | tr '\n' ' ')";; esac
expect "IPv4 LAN to WAN" "$(syn $T-a $T-b $AMAC 4 10.9.0.10 8010 1460)" "MSS 1460 CSUM ok"

section "the counter, and sanity"
if c=$(rc "$SOCK" show counters 2>&1); then pass "show counters answers"; else fail "show counters failed"; fi
n=$(echo "$c" | awk '/tcp-mss clamped/{print $3}')
# Seven sends above were lowered (four IPv4, three IPv6), three segments each; the 1200, the ACK and
# the one after the delete were not.
[ "${n:-0}" -eq 21 ] && pass "tcp-mss clamped counts exactly the segments lowered, both families ($n)" || fail "tcp-mss clamped is '${n:-absent}', want 21"
if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
