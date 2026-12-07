#!/usr/bin/env bash
# 68 — TCP-flag matching in depth (scenario 04 only exercised syn,!ack once). The classic
# stateless-firewall discriminators: block bare SYN connection attempts while letting
# SYN-ACK and established (ACK) traffic through, and catch FIN and NULL scans by their
# flag signatures. Each is a distinct flag mask/value, proven per-term on the wire.
#
#   hostA 10.0.0.10 ─ e68a (ingress-acl guard) teraplane e68b ─ hostB 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
T=e68
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
# send a TCP segment with explicit flags to a port; returns yes/no whether it reached hostB
probe() { # <flags> <dport>
	ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/r.pcap" "tcp and dst host $D" >/dev/null 2>&1 & local q=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *; send(IP(dst='$D')/TCP(sport=6000,dport=$2,flags='$1'), count=3, verbose=0)" 2>/dev/null
	sleep 0.3; kill $q 2>/dev/null; wait $q 2>/dev/null
	tcpdump -n -r "$RUNDIR/r.pcap" 2>/dev/null | grep -qE "> 10\.0\.1\.10\.$2" && echo yes || echo no
}

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
acl { filter guard {
    term no-syn  { protocol tcp; tcp-flags "syn,!ack"; action deny; }                       # bare SYN (connect)
    term no-fin  { protocol tcp; tcp-flags "fin,!ack"; action deny; }                        # FIN scan
    term no-null { protocol tcp; tcp-flags "!syn,!ack,!fin,!rst,!psh,!urg"; action deny; }   # NULL scan
    default-action permit;
} }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1

section "a bare SYN (connection attempt) is blocked; SYN-ACK and ACK are not"
b=$(acl_hits "$SOCK" no-syn)
[ "$(probe S 80)"  = no ]  && pass "a bare SYN is dropped (syn,!ack)"        || fail "bare SYN leaked"
expect_acl_hit "the no-syn term fired for the bare SYN" "$SOCK" no-syn "$b"
[ "$(probe SA 80)" = yes ] && pass "a SYN-ACK passes (has ack, not matched)" || fail "SYN-ACK wrongly blocked"
[ "$(probe A 80)"  = yes ] && pass "an established ACK passes"               || fail "ACK wrongly blocked"

section "a FIN scan is blocked; a normal FIN-ACK (connection close) is not"
b=$(acl_hits "$SOCK" no-fin)
[ "$(probe F 80)"  = no ]  && pass "a lone FIN (scan) is dropped (fin,!ack)" || fail "FIN scan leaked"
expect_acl_hit "the no-fin term fired for the FIN scan" "$SOCK" no-fin "$b"
[ "$(probe FA 80)" = yes ] && pass "a FIN-ACK (graceful close) passes"       || fail "FIN-ACK wrongly blocked"

section "a NULL scan (no flags set) is blocked"
b=$(acl_hits "$SOCK" no-null)
[ "$(probe '' 80)" = no ]  && pass "a NULL segment (no flags) is dropped"    || fail "NULL scan leaked"
expect_acl_hit "the no-null term fired" "$SOCK" no-null "$b"

section "normal data (PSH-ACK) passes untouched"
[ "$(probe PA 80)" = yes ] && pass "a PSH-ACK data segment passes" || fail "data segment wrongly blocked"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
