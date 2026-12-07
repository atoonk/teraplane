#!/usr/bin/env bash
# 218 — PAT port distinctness across hosts. When two different inside hosts use the SAME source port to
# the same destination, masquerade must map them to DISTINCT external ports - otherwise their return
# traffic is indistinguishable and one flow's replies would be delivered to the wrong host. This sends a
# colliding (same sport) flow from two inside hosts and confirms two sessions with different external
# ports, both visible on the WAN as distinct source ports.
#
#   host1 10.0.0.10 ─ e218a (nat inside) ┐
#                                         ├─ teraplane e218w (nat outside) ─ outside 203.0.113.2
#   host2 10.1.0.10 ─ e218b (nat inside) ┘
source "$(dirname "$0")/../lib/common.sh"
T=e218
SOCK="$RUNDIR/$T.sock"

section "Topology (two inside hosts behind one masquerade)"
nsadd $T-1; nsadd $T-2; nsadd $T-w
vlink ${T}a $T-1 eth0; vlink ${T}b $T-2 eth0; vlink ${T}w $T-w eth0
innns $T-1 ip addr add 10.0.0.10/24 dev eth0; innns $T-1 ip route add default via 10.0.0.1
innns $T-2 ip addr add 10.1.0.10/24 dev eth0; innns $T-2 ip route add default via 10.1.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}b { driver afpacket; address 10.1.0.1/24; nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat { masquerade lan { from 10.0.0.0/8; to 203.0.113.1; } }
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-2 ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
M1=$(cat /sys/class/net/${T}a/address); M2=$(cat /sys/class/net/${T}b/address)

section "both inside hosts send from the SAME source port (40000) to the same destination"
CAP="$RUNDIR/w.pcap"; capture $T-w eth0 "udp port 9999" "$CAP"
innns $T-1 python3 -c "from scapy.all import *; sendp([Ether(dst='$M1')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=40000,dport=9999)/Raw(b'h1')]*4, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
innns $T-2 python3 -c "from scapy.all import *; sendp([Ether(dst='$M2')/IP(src='10.1.0.10',dst='203.0.113.2')/UDP(sport=40000,dport=9999)/Raw(b'h2')]*4, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture

section "the two flows are mapped to DISTINCT external ports"
# external source ports seen on the WAN (all should be from 203.0.113.1)
ports=$(tcpdump -nr "$CAP" 2>/dev/null | grep -oE "203\.0\.113\.1\.[0-9]+ > 203\.0\.113\.2\.9999" | grep -oE "113\.1\.[0-9]+" | grep -oE "[0-9]+$" | sort -u)
nports=$(echo "$ports" | grep -c .)
info "distinct external source ports on the WAN: $nports ($(echo $ports | tr '\n' ' '))"
[ "$nports" -ge 2 ] && pass "the two colliding flows got DISTINCT external ports ($nports)" || fail "the flows collided on the external side ($nports port)"
# and two masquerade sessions exist
s=$(rc "$SOCK" -json show nat sessions 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(0); sys.exit()
a=d if isinstance(d,list) else d.get('sessions',[])
print(sum(1 for x in a if '9999' in json.dumps(x)))" 2>/dev/null)
[ "${s:-0}" -ge 2 ] && pass "two distinct masquerade sessions exist ($s)" || fail "expected two sessions, got ${s:-0}"
[ "$(tcpdump -nr "$CAP" 2>/dev/null | grep -cE "10\.[01]\.0\.10")" -eq 0 ] && pass "neither inside address leaked to the WAN" || fail "an inside address leaked"

section "the box is healthy"
expect_ping "host1 -> outside still forwards" $T-1 203.0.113.2
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
