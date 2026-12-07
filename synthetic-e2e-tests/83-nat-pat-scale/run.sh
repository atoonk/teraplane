#!/usr/bin/env bash
# 83 — masquerade / PAT under many concurrent flows. One inside host opens dozens of flows
# to the same external destination; PAT must give each a UNIQUE external source port (no
# collision), rewrite them all to the single external address, and keep a session per flow.
# Scenario 18 checked a couple of sessions; this stresses the port-allocation path.
#
#   inside 10.0.0.10 ─ e83i (nat inside) teraplane e83o (nat outside) ─ wan 203.0.113.2
#   masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e83
SOCK="$RUNDIR/$T.sock"
NFLOWS=50

section "Topology"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0; vlink ${T}o $T-wan eth0
innns $T-in ip addr add 10.0.0.10/24 dev eth0; innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside; }
    ${T}o { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
IMAC=$(cat /sys/class/net/${T}i/address)                    # teraplane's inside-port MAC (send L2 straight to it)
innns $T-in ping -c1 -W1 203.0.113.1 >/dev/null 2>&1        # inside -> gateway
innns $T-in ping -c2 -i0.2 -W1 203.0.113.2 >/dev/null 2>&1  # warm teraplane's ARP to the wan so the burst is not arp-pending

section "$NFLOWS concurrent inside flows each get a UNIQUE external source port"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp and dst port 9999" "$CAP"
innns $T-in python3 -c "from scapy.all import Ether,IP,UDP,Raw,sendp
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.2')/UDP(sport=30000+i,dport=9999)/Raw(b'x') for i in range($NFLOWS)], iface='eth0', verbose=0)" 2>/dev/null
sleep 0.5; stop_capture
# all packets must be sourced from the single external address
ext=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "203.0.113.1\.")
info "packets seen from the external address: $ext"
[ "${ext:-0}" -ge $((NFLOWS - 5)) ] && pass "≈all $NFLOWS flows egressed as the external address 203.0.113.1" || fail "only $ext of $NFLOWS masqueraded"
# count DISTINCT external source ports — should equal the number of flows (no collision)
nports=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -oE "203\.0\.113\.1\.[0-9]+ >" | sort -u | wc -l)
info "distinct external source ports allocated: $nports"
[ "${nports:-0}" -ge $((NFLOWS - 5)) ] && pass "each flow got its own external port (no PAT collision): $nports" || fail "port collisions: only $nports distinct ports for $NFLOWS flows"
# no packet leaked the private source
tcpdump -n -r "$CAP" 2>/dev/null | grep -q "10.0.0.10\." && fail "the private source leaked to the wan" || pass "no private source appeared on the wan"

section "the session table holds a session per flow"
sc=$(rc "$SOCK" show nat 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -oiE "[0-9]+ (created|active|sessions)" | grep -oE "[0-9]+" | sort -rn | head -1)
info "NAT session count: ${sc:-?}"
[ "${sc:-0}" -ge $((NFLOWS - 5)) ] && pass "the session table has ~$NFLOWS sessions" || fail "too few sessions (${sc:-0})"
expect_show "show nat sessions lists the inside host" "$SOCK" "10.0.0.10" -- show nat sessions

section "a normal round-trip still works alongside the burst"
http_server $T-wan 203.0.113.2 80 "wan"
expect_http "inside -> wan:80 (masqueraded) still works" $T-in "http://203.0.113.2/"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
