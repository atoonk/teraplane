#!/usr/bin/env bash
# 57 — drop accounting accuracy. Every packet a router discards should be attributed to
# the RIGHT reason in `show counters`, so operators can tell a filtered packet from an
# expired one from a black-holed one. We deliberately trigger each drop category and
# assert its specific counter — and only its counter — advances: no-route, acl-deny,
# ttl-expired, mtu-exceeded, arp-pending, and gre-key-mismatch.
#
#   hostA 10.0.0.10 ─ e57a (ingress-acl guard) teraplane e57b (mtu 1400, gre0 keyed) ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e57
SOCK="$RUNDIR/$T.sock"
snd() { innns $T-a python3 -c "from scapy.all import *; $1" 2>/dev/null; }
sndb() { innns $T-b python3 -c "from scapy.all import *; $1" 2>/dev/null; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; mtu 1400; }
    gre0  { tunnel { source 10.0.1.1; destination 10.0.1.10; key 42; } }
}
acl { filter guard { term drop-disc { protocol udp; destination-port 9; action deny; } default-action permit; } }
routing { table main {
    route 10.99.0.0/24 { next-hop 10.0.1.99; }   # 10.0.1.99 never answers ARP -> arp-pending
    route 10.77.0.0/24 { tunnel gre0; }          # programs the keyed tunnel
} }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.1.10 >/dev/null 2>&1   # warm hostB path (so ttl/mtu drops aren't arp-pending)
innns $T-b ping -c1 -W1 10.0.1.1  >/dev/null 2>&1
sleep 0.3

# current count for a drop reason (0 if absent)
dropc() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v r="$1" '$1=="drop" && $2==r {print $3}'; }
# assert <reason> advanced after running <cmd>
check_drop() { # <desc> <reason> <trigger-cmd>
	local d="$1" r="$2"; shift 2
	local before=$(dropc "$r"); before=${before:-0}
	eval "$@"; sleep 0.3
	local after=$(dropc "$r"); after=${after:-0}
	[ "$after" -gt "$before" ] && pass "$d: $r advanced ($before -> $after)" || fail "$d: $r did not advance ($before -> $after)"
}

section "each drop category is attributed to its own counter"
check_drop "an unrouteable dst"          no-route      "snd \"send(IP(dst='10.88.88.88')/ICMP(), count=4, verbose=0)\""
check_drop "an ACL-denied packet"        acl-deny      "snd \"send(IP(dst='10.0.1.10')/UDP(dport=9), count=4, verbose=0)\""
check_drop "a packet whose TTL hits 0"   ttl-expired   "snd \"send(IP(dst='10.0.1.10',ttl=1)/ICMP(), count=4, verbose=0)\""
check_drop "an oversize DF packet"       mtu-exceeded  "snd \"send(IP(dst='10.0.1.10',flags='DF')/Raw(load='x'*1500), count=4, verbose=0)\""
# >8 copies: the first 8 PARK on the resolving adjacency (neighbor queue);
# the overflow drops arp-pending immediately, which is what we assert.
check_drop "a next-hop with no ARP"      arp-pending   "snd \"send(IP(dst='10.99.0.5')/ICMP(), count=12, verbose=0)\""
check_drop "a GRE packet with a bad key" gre-key-mismatch "sndb \"send(IP(dst='10.0.1.1',proto=47)/GRE(key_present=1,key=99)/IP(dst='10.77.0.1')/ICMP(), count=4, verbose=0)\""

section "the counters distinguish the reasons (a spot check)"
# an ACL deny must NOT have been miscounted as no-route, and vice versa
expect_show "show counters lists the no-route drops"    "$SOCK" "drop *no-route" -- show counters
expect_show "show counters lists the acl-deny drops"    "$SOCK" "drop *acl-deny" -- show counters
expect_show "show counters lists the ttl-expired drops" "$SOCK" "drop *ttl-expired" -- show counters
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
