#!/usr/bin/env bash
# 159 — a /31 point-to-point link (RFC 3021). On a /31 there is no network or broadcast address to
# reserve: BOTH addresses (x.x.x.0 and x.x.x.1) are usable hosts. teraplane treats prefixes generically,
# so a /31 is accepted and forwards - including using the ".0" address, which classful thinking would
# call the "network address", as a live router interface that answers ARP and forwards. This is the
# standard way to number router-to-router links without burning two addresses per link.
#
#   hostA 10.0.0.10 ─ e159a teraplane e159p (192.0.2.0/31) ── peer 192.0.2.1/31 (owns 198.51.100.0/24)
source "$(dirname "$0")/../lib/common.sh"
T=e159
SOCK="$RUNDIR/$T.sock"

section "Topology (a /31 transit link between teraplane and a peer router)"
nsadd $T-a; nsadd $T-p
vlink ${T}a $T-a eth0; vlink ${T}p $T-p eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
# the peer uses the OTHER /31 address (.1); teraplane uses the ".0" address
innns $T-p ip addr add 192.0.2.1/31 dev eth0
innns $T-p ip addr add 198.51.100.10/24 dev eth0
innns $T-p ip route add default via 192.0.2.0
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
    }
    ${T}p {
        driver afpacket;
        address 192.0.2.0/31;
    }
}
routing {
    table main {
        route 198.51.100.0/24 {
            next-hop 192.0.2.1;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start (the /31 config was rejected?)"; finish; exit 1; }
pass "teraplane accepted the /31 interface config and booted"
innns $T-p ping -c1 -W1 192.0.2.0 >/dev/null 2>&1

section "both /31 addresses are usable hosts (the '.0' address is live, not a reserved network)"
expect_ping "peer (192.0.2.1) reaches teraplane's .0 address 192.0.2.0" $T-p 192.0.2.0
expect_show "the /31 connected route is installed" "$SOCK" "192.0.2.0/31" -- show routes

section "forwarding across the /31 works both ways"
expect_ping "hostA -> a network behind the peer (198.51.100.10) over the /31" $T-a 198.51.100.10
expect_ping "the peer -> hostA (10.0.0.10) back across the /31"               $T-p 10.0.0.10
# on the wire the transit uses the /31 addresses
CAP="$RUNDIR/p.pcap"; capture $T-p eth0 "icmp" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 198.51.100.10 >/dev/null 2>&1
sleep 0.3; stop_capture
pcap_has "the router forwards out its /31 .0 interface toward the peer" "$CAP" "10\.0\.0\.10 > 198\.51\.100\.10"

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
