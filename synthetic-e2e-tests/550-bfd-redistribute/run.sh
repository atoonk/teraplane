#!/usr/bin/env bash
# 550 - `redistribute static` announces a static route with bfd while it is
# installed, against FRR bgpd + bfdd.
#
#   Teraplane e550a 10.0.0.1/24, AS 65001 -- eth0 10.0.0.2/24 [peer: FRR zebra + bfdd + bgpd, AS 65002]
#   route 198.51.100.0/24 { next-hop 10.0.0.2; bfd; }   (announced while its session is usable)
#   route 203.0.113.0/24  { next-hop 10.0.0.2; }        (no bfd: always announced)
#   bgp { redistribute static; neighbor 10.0.0.2 { peer-as 65002; export accept-all; } }
#
# What it holds Teraplane to:
#   - with the session Up, FRR learns both prefixes from us;
#   - the peer's BFD packets dropped (BGP itself untouched, the neighbor has no
#     bfd): our session goes down, 198.51.100.0/24 is withdrawn from the FIB
#     AND from BGP, so FRR no longer has it; 203.0.113.0/24 stays, and the BGP
#     session stays Established;
#   - BFD back: the route is installed and announced again.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-150}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/bfd.sh"
[ -x /usr/lib/frr/bgpd ] || { echo "SKIP: FRR bgpd not installed"; exit $E2E_SKIP; }
command -v iptables >/dev/null || { echo "SKIP: iptables not installed"; exit $E2E_SKIP; }
T=e550
SOCK="$RUNDIR/$T.sock"
NH=10.0.0.2
P=198.51.100.0/24
C=203.0.113.0/24

section "Topology"
nsadd $T-p
vlink ${T}a $T-p eth0
innns $T-p ip addr add $NH/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
}
routing {
    table main {
        route $P { next-hop $NH; bfd; }
        route $C { next-hop $NH; }
    }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        redistribute static;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor $NH { peer-as 65002; export accept-all; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
frr_bfd_start $T-p /run/frr-$T "bfd
 peer 10.0.0.1 interface eth0
$BFD_TIMERS
 !
!" "router bgp 65002
 bgp router-id $NH
 no bgp ebgp-requires-policy
 neighbor 10.0.0.1 remote-as 65001
!" || { finish; exit 1; }
# frr_from_us <prefix>: 0 FRR's BGP table has it from us, 1 it has no such
# path, 2 the query failed or did not answer in JSON; one query each.
frr_from_us() { vty -c "show bgp ipv4 unicast $1 json" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except ValueError:
    sys.exit(2)
sys.exit(0 if any(p.get("peer", {}).get("peerId") == "10.0.0.1" for p in d.get("paths", [])) else 1)'; }
frr_has() { frr_from_us "$1"; }
frr_lacks() { frr_from_us "$1"; [ $? -eq 1 ]; }
fib_has() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^${1//./\\.} " >/dev/null; }
fib_lacks() { local o; o=$(rc "$SOCK" show routes 2>/dev/null) || return 1; ! sed 's/\x1b\[[0-9;]*m//g' <<<"$o" | grep -E "^${1//./\\.} " >/dev/null; }
established() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "${NH//./\\.} .*ESTABLISHED" >/dev/null; }

section "BFD Up: both static routes installed and announced"
expect_eventually "BFD session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "BGP to $NH Established" 60 established
expect_eventually "$P installed" 5 fib_has $P
expect_eventually "FRR learned $P from us" 15 frr_has $P
expect_eventually "FRR learned $C from us" 5 frr_has $C

section "the peer's BFD packets dropped: $P withdrawn from the FIB and from BGP, the rest stays"
innns $T-p iptables -A OUTPUT -p udp --dport 3784 -j DROP
expect_eventually "BFD session down" 3 bfd_is "$SOCK" $NH down
expect_eventually "$P withdrawn from the FIB" 3 fib_lacks $P
expect_eventually "FRR no longer has $P" 10 frr_lacks $P
frr_has $C && pass "FRR still has $C (no bfd)" || fail "FRR lost $C"
established && pass "BGP still Established (the neighbor has no bfd)" || fail "BGP is not Established"

section "BFD back: $P installed and announced again"
innns $T-p iptables -D OUTPUT -p udp --dport 3784 -j DROP
expect_eventually "BFD session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "$P installed" 5 fib_has $P
expect_eventually "FRR learned $P from us again" 10 frr_has $P

[ "$FAIL" -gt 0 ] && { bfd_dump "$SOCK"; vty -c "show bgp ipv4 unicast" | sed 's/^/    frr: /'; }
frr_stop
finish
