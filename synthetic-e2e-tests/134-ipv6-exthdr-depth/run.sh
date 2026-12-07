#!/usr/bin/env bash
# 134 — IPv6 extension-header classification, the part attackers poke at. An ACL that filters by L4
# port has to walk the header chain to find the port, and teraplane does - with the right trade-offs:
#   - AH (proto 51) is length-walked, so a TCP port hidden behind an Authentication Header is still
#     classified and a deny term still fires (no evasion).
#   - ESP (proto 50) is encrypted past the header, so no L4 port is visible; such traffic is routed
#     but a port-based term cannot match it (you must filter ESP by protocol/address instead).
#   - a chain longer than the parser bound cannot be L4-classified, so the ACL FAILS CLOSED and
#     drops it (counter ipv6-hdr-chain) instead of letting it slip past on default-permit - closing
#     the extension-header evasion (RFC 7112) where an attacker buries a blocked port under padding.
# Scenario 39 covered hop-by-hop/routing/dest-opt matching; this pins AH/ESP + the chain fail-close.
#
#   hostA 2001:db8:a::10 ─ e134a (ingress-acl guard) teraplane e134b ─ hostB 2001:db8:b::10
source "$(dirname "$0")/../lib/common.sh"
T=e134
SOCK="$RUNDIR/$T.sock"
drops() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop"{s+=$3} END{print s+0}'; }
hdrchain() { rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && $2=="ipv6-hdr-chain"{print $3+0}'; }

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-a ip -6 route add default via 2001:db8:a::1
innns $T-b ip -6 addr add 2001:db8:b::10/64 dev eth0 nodad; innns $T-b ip -6 route add default via 2001:db8:b::1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 2001:db8:a::1/64;
        ingress-acl guard;
    }
    ${T}b {
        driver afpacket;
        address 2001:db8:b::1/64;
    }
}
acl {
    filter guard {
        term no-telnet {
            family inet6;
            protocol tcp;
            destination-port 23;
            count blk-telnet;
            action deny;
        }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping6 -c1 -W1 2001:db8:a::1 >/dev/null 2>&1; innns $T-b ping6 -c1 -W1 2001:db8:b::1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
send() { innns $T-a python3 -c "from scapy.all import *; $1; sendp(Ether(dst='$IMAC')/pkt, iface='eth0', count=3, verbose=0)" 2>/dev/null; }

section "baseline: a plain TCP/23 is denied at ingress"
h0=$(acl_hits "$SOCK" no-telnet)
CAP="$RUNDIR/tel.pcap"; capture $T-b eth0 "ip6 and tcp port 23" "$CAP"
send "pkt=IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/TCP(dport=23,flags='S')"
sleep 0.4; stop_capture
pcap_lacks "plain TCP/23 did not reach hostB" "$CAP" "2001:db8:b::10\.23"
[ "$(acl_hits "$SOCK" no-telnet)" -gt "${h0:-0}" ] && pass "the deny term fired on plain TCP/23" || fail "deny term did not fire on plain TCP/23"

section "AH (proto 51): the port behind an Authentication Header is still classified -> DENIED"
h1=$(acl_hits "$SOCK" no-telnet)
send "pkt=IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/AH(nh=6,payloadlen=4,icv=b'\\x00'*12)/TCP(dport=23,flags='S')"
sleep 0.3
[ "$(acl_hits "$SOCK" no-telnet)" -gt "${h1:-0}" ] && pass "AH-wrapped TCP/23 was classified and DENIED (no evasion)" || fail "AH-wrapped TCP/23 slipped past the deny term"

section "ESP (proto 50): opaque payload -> routed, but a port term cannot match it"
h2=$(acl_hits "$SOCK" no-telnet)
CAP2="$RUNDIR/esp.pcap"; capture $T-b eth0 "ip6" "$CAP2"
send "pkt=IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/ESP(spi=1,seq=1)/Raw(b'x'*16)"
sleep 0.4; stop_capture
pcap_has "the ESP packet was routed to hostB (L3 forwarding)" "$CAP2" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(acl_hits "$SOCK" no-telnet)" -eq "${h2:-0}" ] && pass "the port-based deny term did NOT match ESP (ports invisible)" || fail "the port term wrongly matched ESP"

section "a deep header chain FAILS CLOSED (dropped), it does NOT evade the port deny"
h3=$(acl_hits "$SOCK" no-telnet); c0=$(hdrchain)
CAP3="$RUNDIR/deep.pcap"; capture $T-b eth0 "ip6 host 2001:db8:b::10" "$CAP3"
send "ext=IPv6ExtHdrDestOpt()
for _ in range(8): ext=ext/IPv6ExtHdrDestOpt()
pkt=IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/ext/TCP(dport=23,flags='S')"
sleep 0.4; stop_capture
pcap_lacks "the deep-chain TCP/23 did NOT reach hostB (dropped, no evasion)" "$CAP3" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(hdrchain)" -gt "${c0:-0}" ] && pass "the deep chain was dropped and counted under ipv6-hdr-chain" || fail "no ipv6-hdr-chain drop recorded"
[ "$(acl_hits "$SOCK" no-telnet)" -eq "${h3:-0}" ] && pass "the port deny did not fire (dropped before classification, fail closed)" || fail "the port deny unexpectedly matched the deep chain"

section "a chain WITHIN the parser bound is still classified (no over-drop)"
h4=$(acl_hits "$SOCK" no-telnet); c1=$(hdrchain)
CAP4="$RUNDIR/short.pcap"; capture $T-b eth0 "ip6 host 2001:db8:b::10" "$CAP4"
send "ext=IPv6ExtHdrDestOpt()/IPv6ExtHdrDestOpt()/IPv6ExtHdrDestOpt()
pkt=IPv6(src='2001:db8:a::10',dst='2001:db8:b::10')/ext/TCP(dport=23,flags='S')"
sleep 0.4; stop_capture
pcap_lacks "the short-chain TCP/23 did NOT reach hostB (classified + denied by the port term)" "$CAP4" "2001:db8:a::10 > 2001:db8:b::10"
[ "$(acl_hits "$SOCK" no-telnet)" -gt "${h4:-0}" ] && pass "a within-bound chain is still port-classified and denied normally" || fail "the port term missed a within-bound chain"
[ "$(hdrchain)" -eq "${c1:-0}" ] && pass "a within-bound chain is NOT swept up by the fail-close (precise)" || fail "a legitimate short chain was wrongly failed-closed"

section "sanity"
expect_ping6 "ordinary v6 traffic still flows" $T-a 2001:db8:b::10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
