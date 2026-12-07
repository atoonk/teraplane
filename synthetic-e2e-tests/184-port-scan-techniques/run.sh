#!/usr/bin/env bash
# 184 — the classic nmap-style port-scan flag tricks (Xmas, NULL, FIN, and the plain SYN connect
# scan). teraplane is a STATELESS forwarding plane: it doesn't track connections, so it neither drops nor
# rewrites these on its own - a stateless ACL tcp-flags term is the thing that stops them. This pins
# both halves: without a matching term the odd-flag probes are forwarded like any packet (teraplane is
# transparent, it is not a stateful firewall), and WITH a tcp-flags filter each scan type is blocked
# and counted. (Scenario 68 exercised the match surface; this frames the actual scan techniques.)
#
#   hostA 10.0.0.10 ─ e184a (ingress-acl guard) teraplane e184b ─ hostB 10.9.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e184
SOCK="$RUNDIR/$T.sock"

section "Topology (a filter blocking the odd-flag scans, but not a normal established ACK)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.10/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        ingress-acl guard;
    }
    ${T}b {
        driver afpacket;
        address 10.9.0.1/24;
    }
}
acl {
    filter guard {
        term xmas { protocol tcp; tcp-flags "fin,psh,urg"; count blk-xmas; action deny; }
        term null { protocol tcp; tcp-flags "!syn,!ack,!fin,!rst,!psh,!urg"; count blk-null; action deny; }
        term fin  { protocol tcp; tcp-flags "fin,!ack"; count blk-fin; action deny; }
        term syn  { protocol tcp; tcp-flags "syn,!ack"; count blk-syn; action deny; }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-b ping -c1 -W1 10.9.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)
scan() { innns $T-a python3 -c "from scapy.all import *
f='$1'; f=0 if f=='0' else f   # '0' means the NULL scan (no flags), not the letter zero
sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.9.0.10')/TCP(sport=1234,dport=80,flags=f), iface='eth0', count=3, verbose=0)" 2>/dev/null; }

section "each scan technique is blocked and counted by its term"
for spec in "FPU:xmas:Xmas scan" "0:null:NULL scan" "F:fin:FIN scan" "S:syn:SYN connect scan"; do
	fl=${spec%%:*}; term=$(echo "$spec"|cut -d: -f2); name=$(echo "$spec"|cut -d: -f3)
	h=$(acl_hits "$SOCK" $term)
	CAP="$RUNDIR/$term.pcap"; capture $T-b eth0 "tcp port 80" "$CAP"
	scan "$fl"
	sleep 0.3; stop_capture
	pcap_lacks "the $name did not reach hostB" "$CAP" "10\.9\.0\.10\.80"
	[ "$(acl_hits "$SOCK" $term)" -gt "${h:-0}" ] && pass "the $name was blocked (term $term fired)" || fail "the $name was not blocked"
done

section "a normal established ACK is transparent (teraplane is stateless, not a stateful firewall)"
CAP="$RUNDIR/ack.pcap"; capture $T-b eth0 "tcp port 80" "$CAP"
scan "A"
sleep 0.3; stop_capture
pcap_has "a plain ACK passes (no scan-flag term matched it)" "$CAP" "10\.9\.0\.10\.80"
expect_ping "ordinary forwarding still works" $T-a 10.9.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
