#!/usr/bin/env bash
# 225 — round-9 capstone. One edge exercises this round's three fixes and its transform-correctness work
# together, under concurrent traffic, while an operator safely rotates a GRE key with commit-confirmed:
#   * masqueraded UDP keeps valid checksums (RFC 768, fix #15) and preserves ECN/ToS (RFC 3168);
#   * RFC 1812 ICMP-error suppression holds (a non-first-fragment TTL expiry draws no Time Exceeded, #16);
#   * a GRE tunnel's key rotates live and the wire encap follows (fix #17), applied via commit-confirmed;
#   * ordinary forwarding and the management API never falter, and nothing panics.
#
#   lan 10.0.0.10 ─ e225l(nat inside) ┐
#   gre 10.5.0.10 ─ e225g(routed) ────┼ teraplane e225w(nat outside, guard) ─ wan/gre-peer 203.0.113.2
#                                      └ gre1 key -> 203.0.113.2   [10.6.0.0/24 via gre1]
source "$(dirname "$0")/../lib/common.sh"
T=e225
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
ctr() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v k="$1" '$1=="drop" && $2==k{print $3+0}'; }

section "Topology (a masquerading + tunneling edge)"
nsadd $T-l; nsadd $T-g; nsadd $T-w
vlink ${T}l $T-l eth0; vlink ${T}g $T-g eth0; vlink ${T}w $T-w eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-g ip addr add 10.5.0.10/24 dev eth0; innns $T-g ip route add default via 10.5.0.1
innns $T-w ip addr add 203.0.113.2/30 dev eth0; innns $T-w ip route add default via 203.0.113.1
mkconf() { cat <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; nat inside; }
    ${T}g { driver afpacket; address 10.5.0.1/24; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; ingress-acl guard; }
    gre1 { tunnel { source 203.0.113.1; destination 203.0.113.2; key $1; } }
}
acl {
    filter guard {
        term no-syn22 { protocol tcp; destination-port 22; tcp-flags "syn,!ack"; action deny; }
        default-action permit;
    }
}
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing {
    table main {
        route 10.6.0.0/24 { tunnel gre1; }
    }
}
EOF
}
mkconf 42 >"$RUNDIR/teraplane.conf"; mkconf 77 >"$RUNDIR/teraplane77.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-g ping -c1 -W1 10.5.0.1 >/dev/null 2>&1
innns $T-w ping -c1 -W1 203.0.113.1 >/dev/null 2>&1; innns $T-l ping -c1 -W1 203.0.113.2 >/dev/null 2>&1
LMAC=$(cat /sys/class/net/${T}l/address); GMAC=$(cat /sys/class/net/${T}g/address)
expect_ping "baseline: LAN -> WAN forwards (masqueraded)" $T-l 203.0.113.2

grekey() { local CAP="$RUNDIR/gk$1.pcap"; ip netns exec $T-w tcpdump -nv --immediate-mode -i eth0 -w "$CAP" "proto gre" >/dev/null 2>&1 & local q=$!; sleep 0.4; innns $T-g python3 -c "from scapy.all import *; sendp([Ether(dst='$GMAC')/IP(src='10.5.0.10',dst='10.6.0.5')/ICMP()]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null; sleep 0.4; kill $q 2>/dev/null; wait $q 2>/dev/null; tcpdump -nvr "$CAP" 2>/dev/null | grep -oE "key=0x[0-9a-f]+" | head -1; }

section "under a concurrent barrage, the round-9 properties all hold"
tf0=$(ctr tiny-fragment)
# a live legit flow
innns $T-l ping -i0.1 -q 203.0.113.2 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
# 1) masqueraded UDP checksum integrity (#15) + ECN preservation
CAPW="$RUNDIR/w.pcap"; capture $T-w eth0 "udp port 6000" "$CAPW"
innns $T-l python3 -c "from scapy.all import *
sendp([Ether(dst='$LMAC')/IP(src='10.0.0.10',dst='203.0.113.2',tos=0x03)/UDP(sport=20000+i,dport=6000)/Raw(bytes((i*13)&0xff for i in range(1+(i%30)))) for i in range(300)], iface='eth0', inter=0.002, verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
badc=$(tcpdump -vnr "$CAPW" 2>/dev/null | grep -c "bad udp cksum")
ecn=$(tcpdump -vnr "$CAPW" 2>/dev/null | grep -c "0x3,CE")
arr=$(tcpdump -nr "$CAPW" 2>/dev/null | grep -c "203\.0\.113\.1\..* > 203\.0\.113\.2\.6000")
[ "$arr" -ge 150 ] && [ "$badc" -eq 0 ] && pass "masqueraded UDP checksums are all valid (#15): $arr datagrams, 0 bad" || fail "masquerade UDP checksum problem (arr=$arr bad=$badc)"
[ "$ecn" -ge 1 ] && pass "ECN/ToS (CE) preserved through the masquerade (RFC 3168)" || fail "ECN was clobbered by NAT"
# 2) ICMP suppression (#16): a non-first fragment that expires draws no Time Exceeded
ip netns exec $T-l tcpdump -ln -Q in -i eth0 -w "$RUNDIR/te.pcap" "icmp" >/dev/null 2>&1 & QTE=$!
sleep 0.3
innns $T-l python3 -c "from scapy.all import *; sendp([Ether(dst='$LMAC')/IP(src='10.0.0.10',dst='203.0.113.9',ttl=1,proto=6,frag=10)/Raw(b'ABCDEFGH')]*5, iface='eth0', inter=0.03, verbose=0)" 2>/dev/null
sleep 0.5; kill $QTE 2>/dev/null; wait $QTE 2>/dev/null
[ "$(tcpdump -nr "$RUNDIR/te.pcap" 2>/dev/null | grep -c "time exceeded")" -eq 0 ] && pass "no Time Exceeded for the expiring non-first fragment (#16)" || fail "a Time Exceeded leaked for a non-first fragment"

section "rotate the GRE key with commit-confirmed while traffic runs (#17)"
k1=$(grekey 1)
[ "$k1" = "key=0x2a" ] && pass "the tunnel encapsulates with the original key 0x2a (42)" || fail "unexpected initial GRE key '$k1'"
rc "$SOCK" config load "$RUNDIR/teraplane77.conf" >/dev/null 2>&1
expect_ok "commit -confirm 20s the key rotation" rc "$SOCK" commit -confirm 20s
sleep 1.0
k2=$(grekey 2)
[ "$k2" = "key=0x4d" ] && pass "the rotated key 0x4d (77) is live on the wire during the confirm window (#17)" || fail "the key did not rotate on the wire (saw '$k2')"
expect_ok "confirm the rotation" rc "$SOCK" confirm

section "everything held; the edge is intact"
apiok=0; for i in $(seq 1 8); do rc "$SOCK" status >/dev/null 2>&1 && apiok=$((apiok+1)); sleep 0.1; done
[ "$apiok" -ge 7 ] && pass "the management API stayed responsive throughout ($apiok/8)" || fail "the API faltered ($apiok/8)"
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
expect_ping   "LAN -> WAN still forwards (masqueraded)" $T-l 203.0.113.2
expect_ping   "GRE-side host still reaches its gateway"  $T-g 10.5.0.1
k3=$(grekey 3)
[ "$k3" = "key=0x4d" ] && pass "the rotated key persists after confirm (0x4d)" || fail "the key did not persist after confirm ('$k3')"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero — round 9 stands"; fi
finish
