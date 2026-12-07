#!/usr/bin/env bash
# 114 — the event stream fans out to MULTIPLE concurrent subscribers, each with its own
# filter. Two `events` clients attach at once; a burst of commits + RIB changes must be
# delivered to BOTH (a broadcast, not a hand-off), and each client's own -filter applies
# independently — an unfiltered client sees route events a commit-only client does not.
source "$(dirname "$0")/../lib/common.sh"
T=e114
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start the daemon"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1

section "two subscribers attach (one unfiltered, one commit-only), then a burst fires"
E1="$RUNDIR/sub1.log"; E2="$RUNDIR/sub2.log"
timeout 8 "$TERACTL" -socket "$SOCK" events                 >"$E1" 2>&1 & S1=$!; _PIDS+=("$S1")
timeout 8 "$TERACTL" -socket "$SOCK" events -filter commit  >"$E2" 2>&1 & S2=$!; _PIDS+=("$S2")
sleep 1.0
for i in 1 2 3 4 5; do
	rc "$SOCK" set routing table main route 10.5.$i.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
	rc "$SOCK" commit -comment "burst-$i" >/dev/null 2>&1
	rc "$SOCK" rib add bgp 10.9.$i.0/24 10.1.0.2 >/dev/null 2>&1
done
sleep 1.5
kill $S1 $S2 2>/dev/null; wait $S1 $S2 2>/dev/null

section "BOTH subscribers received the commit events (fan-out, not hand-off)"
c1=$(grep -c "burst-" "$E1"); c2=$(grep -c "burst-" "$E2")
info "commit events: subscriber1=$c1  subscriber2=$c2 (fired 5)"
[ "$c1" -ge 5 ] && pass "the unfiltered subscriber got all 5 commit events" || fail "sub1 missed commits ($c1)"
[ "$c2" -ge 5 ] && pass "the commit-only subscriber ALSO got all 5 commit events (broadcast)" || fail "sub2 missed commits ($c2)"

section "each subscriber's filter is applied independently"
r1=$(grep -c "\broute\b" "$E1")
info "route events: subscriber1(unfiltered)=$r1"
[ "$r1" -ge 1 ] && pass "the unfiltered subscriber received route events too" || fail "sub1 got no route events ($r1)"
if grep -qE "\broute\b" "$E2"; then fail "the commit-only subscriber wrongly got a route event"; else pass "the commit-only subscriber received NO route events (its filter held)"; fi

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
