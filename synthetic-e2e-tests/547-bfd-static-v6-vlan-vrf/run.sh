#!/usr/bin/env bash
# 547 - 546 in IPv6, on VLAN 100 of a port, in table red: a static default
# route ::/0 follows its next-hop's BFD session, against FRR bfdd.
#
#   Teraplane e547a.100 2001:db8:a::1/64 (table red) -- eth0.100 2001:db8:a::2/64 [peer: FRR zebra + bfdd]
#   table red { route ::/0 { next-hop 2001:db8:a::2; bfd; } }
#
# What it holds Teraplane to, as in 546: no route before Up; 100% loss on the
# peer's side takes the session down within 1000 ms and withdraws the route;
# the loss lifted, both are back; FRR's AdminDown takes the session down with
# diag neighbor-signaled-down and withdraws the route (RFC 5882 3.2). Here the session runs over
# IPv6 (hop limit 255, a UDP checksum that is not optional) on a tagged
# sub-interface, and the route is in a table that is not main.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-150}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/bfd.sh"
T=e547
SOCK="$RUNDIR/$T.sock"
NH=2001:db8:a::2
ME=2001:db8:a::1

section "Topology"
nsadd $T-p
vlink ${T}a $T-p eth0
innns $T-p ip link add link eth0 name eth0.100 type vlan id 100
innns $T-p ip link set eth0.100 up
innns $T-p ip -6 addr add $NH/64 dev eth0.100 nodad
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; vlan 100 { table red; address $ME/64; } }
}
routing {
    table main { }
    table red {
        route ::/0 { next-hop $NH; bfd; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# fib_default: 0 the route is there, 1 it is not, 2 the query failed; the
# negative check (fib_no_default) holds only on an answer without it.
fib_default() {
	local o; o=$(rc "$SOCK" show routes -table red 2>/dev/null) || return 2
	# grep reads it all (no -q): an early exit would SIGPIPE sed, a failure under pipefail
	printf '%s\n' "$o" | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^::/0 .*$NH" >/dev/null
}
fib_has_default() { fib_default; }
fib_no_default() { fib_default; [ $? -eq 1 ]; }

section "no peer yet: the session is down and the route is not installed"
expect_eventually "show bfd has the session to $NH" 5 bfd_is "$SOCK" $NH down
[ "$(bfd_field "$SOCK" $NH interface)" = ${T}a.100 ] && pass "on ${T}a.100" || fail "interface: '$(bfd_field "$SOCK" $NH interface)'"
[ "$(bfd_field "$SOCK" $NH table)" = red ] && pass "in table red" || fail "table: '$(bfd_field "$SOCK" $NH table)'"
[ "$(bfd_field "$SOCK" $NH clients)" = "static red ::/0" ] && pass "its client is red's static default route" || fail "clients: '$(bfd_field "$SOCK" $NH clients)'"
sleep 1
fib_no_default && pass "::/0 is not in red's FIB" || fail "::/0 is installed in red with its session down (or show routes failed)"

section "FRR bfdd comes up: the session comes Up, the route is installed"
frr_bfd_start $T-p /run/frr-$T "bfd
 peer $ME local-address $NH interface eth0.100
$BFD_TIMERS
 !
!" || { finish; exit 1; }
expect_eventually "session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "FRR sees it up too" 5 frr_peer_is $ME up
expect_eventually "::/0 via $NH is installed in red" 5 fib_has_default
expect_eventually "detection time 900 ms" 3 bfd_detect_is "$SOCK" $NH 900
info "$(rc "$SOCK" show bfd 2>&1 | tail -1)"

section "100% loss on the peer's side: down within ${BFD_BOUND_MS} ms, the route withdrawn"
cut_ms $T-p eth0 bfd_is "$SOCK" $NH down
expect_cut "session down"
[ "$(bfd_field "$SOCK" $NH diag)" = detection-time-expired ] && pass "diag detection-time-expired" || fail "diag: $(bfd_field "$SOCK" $NH diag)"
expect_eventually "::/0 is withdrawn from red" 2 fib_no_default

section "the loss lifted: Up again, the route back"
uncut $T-p eth0
expect_eventually "session Up" 15 bfd_is "$SOCK" $NH up
expect_eventually "::/0 via $NH is installed in red again" 5 fib_has_default

section "FRR shuts its session down (AdminDown): ours goes down, the route is withdrawn"
frr_bfd_conf "bfd" "peer $ME local-address $NH interface eth0.100" "shutdown"
expect_eventually "session down" 3 bfd_is "$SOCK" $NH down
[ "$(bfd_field "$SOCK" $NH diag)" = neighbor-signaled-down ] && pass "diag neighbor-signaled-down" || fail "diag: $(bfd_field "$SOCK" $NH diag)"
expect_eventually "::/0 is withdrawn from red" 2 fib_no_default
frr_bfd_conf "bfd" "peer $ME local-address $NH interface eth0.100" "no shutdown"
expect_eventually "FRR's no shutdown: session Up again" 15 bfd_is "$SOCK" $NH up
expect_eventually "and ::/0 is back in red" 5 fib_has_default

[ "$FAIL" -gt 0 ] && bfd_dump "$SOCK"
frr_stop
finish
