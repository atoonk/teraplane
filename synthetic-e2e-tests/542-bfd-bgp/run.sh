#!/usr/bin/env bash
# 542 - A BGP neighbor with bfd, against FRR bgpd + bfdd: BFD takes the BGP
# session down long before its hold timer would.
#
#   Teraplane e542a 10.0.0.1/24, AS 65001 -- eth0 10.0.0.2/24 [peer: FRR zebra + bfdd + bgpd, AS 65002]
#   bgp { neighbor 10.0.0.2 { peer-as 65002; bfd; } }
#
# What it holds Teraplane to:
#   - the BGP session comes up with or without BFD (BGP never waits on BFD),
#     and the neighbor's BFD session comes Up with `bgp 10.0.0.2` as its client;
#   - 100% loss on the peer's side: the BGP session is no longer Established
#     within 1000 ms of the cut. The hold time is the default 90 s (FRR offers
#     180): only BFD can take it down that fast;
#   - the loss lifted, BFD comes Up again and BGP is re-established.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-200}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/bfd.sh"
[ -x /usr/lib/frr/bgpd ] || { echo "SKIP: FRR without bgpd"; exit $E2E_SKIP; }
T=e542
SOCK="$RUNDIR/$T.sock"
NH=10.0.0.2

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
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        neighbor $NH { peer-as 65002; bfd; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# bgp_state: 0 Established, 1 not, 2 the query failed; the negative check
# (not_established) holds only on an answer that says so.
bgp_state() {
	local o; o=$(rc "$SOCK" show bgp 2>/dev/null) || return 2
	# grep reads it all (no -q): an early exit would SIGPIPE sed, a failure under pipefail
	printf '%s\n' "$o" | sed 's/\x1b\[[0-9;]*m//g' | grep -E "${NH//./\\.} .*ESTABLISHED" >/dev/null
}
established() { bgp_state; }
not_established() { bgp_state; [ $? -eq 1 ]; }

section "FRR bgpd + bfdd: BGP Established, BFD Up"
frr_bfd_start $T-p /run/frr-$T "bfd
 profile lab
$BFD_TIMERS
 !
!" "router bgp 65002
 bgp router-id $NH
 no bgp ebgp-requires-policy
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 bfd profile lab
!" || { finish; exit 1; }
expect_eventually "BGP session to $NH Established" 60 established
expect_eventually "BFD session Up" 15 bfd_is "$SOCK" $NH up
[ "$(bfd_field "$SOCK" $NH clients)" = "bgp $NH" ] && pass "its client is bgp $NH" || fail "clients: '$(bfd_field "$SOCK" $NH clients)'"
expect_eventually "FRR sees it up too" 5 frr_peer_is 10.0.0.1 up
expect_eventually "detection time 900 ms" 3 bfd_detect_is "$SOCK" $NH 900
info "$(rc "$SOCK" show bfd 2>&1 | tail -1)"
info "$(rc "$SOCK" show bgp 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -E "${NH//./\\.} ")"

section "100% loss on the peer's side: BGP is no longer Established within ${BFD_BOUND_MS} ms"
cut_ms $T-p eth0 not_established
expect_cut "BGP no longer Established"
expect_eventually "BFD session down" 2 bfd_is "$SOCK" $NH down
[ "$(bfd_field "$SOCK" $NH diag)" = detection-time-expired ] && pass "diag detection-time-expired" || fail "diag: $(bfd_field "$SOCK" $NH diag)"

section "the loss lifted: BFD Up, BGP re-established"
uncut $T-p eth0
expect_eventually "BFD session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "BGP session to $NH Established again" 120 established

[ "$FAIL" -gt 0 ] && { bfd_dump "$SOCK"; rc "$SOCK" show bgp 2>&1 | sed 's/^/    bgp: /'; vty -c "show bgp summary" | sed 's/^/    frr: /'; }
frr_stop
finish
