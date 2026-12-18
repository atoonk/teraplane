#!/usr/bin/env bash
# 549 - Three static routes to one next-hop share one BFD session, against FRR
# bfdd; the session goes, with an AdminDown, when its last client does.
#
#   Teraplane e549a 10.0.0.1/24 -- eth0 10.0.0.2/24 [peer: FRR zebra + bfdd]
#   route 10.9.{1,2,3}.0/24 { next-hop 10.0.0.2; bfd; }
#
# What it holds Teraplane to:
#   - one session, one `show bfd` line, three clients;
#   - `bfd` deleted from one route and committed: the session stays Up, with
#     two clients, and the route without bfd stays installed;
#   - deleted from the other two: the session is gone from `show bfd`, and FRR
#     sees our AdminDown (RFC 5880 6.8.16): its session goes down with remote
#     diagnostic "administratively down", not a detection-time expiry.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-150}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/bfd.sh"
T=e549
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
    table main {
        route 10.9.1.0/24 { next-hop $NH; bfd; }
        route 10.9.2.0/24 { next-hop $NH; bfd; }
        route 10.9.3.0/24 { next-hop $NH; bfd; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
installed() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "^${1//./\\.} .*$NH"; }
unbfd() { rc "$SOCK" delete routing table main route "$1" bfd && rc "$SOCK" commit; }

section "FRR bfdd: one session, three clients"
frr_bfd_start $T-p /run/frr-$T "bfd
 peer 10.0.0.1 interface eth0
$BFD_TIMERS
 !
!" || { finish; exit 1; }
expect_eventually "session Up" 15 bfd_is "$SOCK" $NH up
[ "$(bfd_count "$SOCK")" = 1 ] && pass "show bfd has one session" || fail "show bfd has $(bfd_count "$SOCK") sessions"
c="static 10.9.1.0/24,static 10.9.2.0/24,static 10.9.3.0/24"
[ "$(bfd_field "$SOCK" $NH clients)" = "$c" ] && pass "its clients are the three routes" || fail "clients: '$(bfd_field "$SOCK" $NH clients)'"
info "$(rc "$SOCK" show bfd 2>&1 | tail -1)"
for p in 10.9.1.0/24 10.9.2.0/24 10.9.3.0/24; do expect_eventually "$p installed" 5 installed $p; done

section "bfd deleted from one route: the session stays Up"
expect_ok "delete routing table main route 10.9.1.0/24 bfd; commit" unbfd 10.9.1.0/24
d=$(bfd_field "$SOCK" $NH downs)
sleep 1.5   # past a detection time
bfd_is "$SOCK" $NH up && [ "$(bfd_field "$SOCK" $NH downs)" = "$d" ] && pass "the session stayed Up, no down counted" \
	|| fail "state $(bfd_field "$SOCK" $NH state), downs $(bfd_field "$SOCK" $NH downs) (was $d)"
[ "$(bfd_field "$SOCK" $NH clients)" = "static 10.9.2.0/24,static 10.9.3.0/24" ] && pass "its clients are the two routes left" \
	|| fail "clients: '$(bfd_field "$SOCK" $NH clients)'"
installed 10.9.1.0/24 && pass "10.9.1.0/24, without bfd now, stays installed" || fail "10.9.1.0/24 is gone"
frr_peer_is 10.0.0.1 up && pass "FRR's session is still up" || fail "FRR: $(frr_peer 10.0.0.1 status)"

section "bfd deleted from the last two: the session goes, FRR hears AdminDown"
expect_ok "delete bfd from 10.9.2.0/24; commit" unbfd 10.9.2.0/24
bfd_is "$SOCK" $NH up && pass "one client left: still Up" || fail "state $(bfd_field "$SOCK" $NH state)"
expect_ok "delete bfd from 10.9.3.0/24; commit" unbfd 10.9.3.0/24
expect_eventually "show bfd has no session" 3 sh -c "[ \"\$($TERACTL -socket $SOCK show bfd 2>&1)\" = 'no bfd sessions' ]"
expect_eventually "FRR: the session is down" 3 frr_peer_is 10.0.0.1 down
r=$(frr_peer 10.0.0.1 remote-diagnostic)
[ "$r" = "administratively down" ] && pass "FRR: remote diagnostic administratively down" || fail "FRR: remote diagnostic '$r'"
info "$(vty -c 'show bfd peers' | grep -iE 'status|diagnostic' | sed 's/^[[:space:]]*//' | paste -sd, -)"
for p in 10.9.1.0/24 10.9.2.0/24 10.9.3.0/24; do installed $p || fail "$p is gone with its bfd"; done
pass "the three routes stay installed, without bfd"

[ "$FAIL" -gt 0 ] && { bfd_dump "$SOCK"; vty -c "show bfd peers json" | sed 's/^/    frr-json: /'; }
frr_stop
finish
