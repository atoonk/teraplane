#!/usr/bin/env bash
# 50 — the event stream (`teractl events`, server-sent events). Subscribers see live
# commit and RIB best-path changes as they happen. Validates that a commit produces a
# `commit` event (with generation + change count + comment), that a RIB agent route
# injection produces a `route` event, and that `-filter` restricts the stream to the
# requested types.
source "$(dirname "$0")/../lib/common.sh"
T=e50
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start the daemon (dummy netdevs; no traffic needed)"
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

section "the unfiltered stream sees BOTH a commit and a route event"
EV="$RUNDIR/ev.log"
timeout 7 "$TERACTL" -socket "$SOCK" events >"$EV" 2>&1 & EVPID=$!; _PIDS+=("$EVPID")
sleep 1.0
# trigger a commit
rc "$SOCK" set routing table main route 10.5.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
rc "$SOCK" commit -comment ev-commit-50 >/dev/null 2>&1
sleep 0.5
# trigger a RIB best-path change (agent route injection)
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add bgp 10.9.0.0/24 10.1.0.2 >/dev/null 2>&1
sleep 1.0
kill $EVPID 2>/dev/null; wait $EVPID 2>/dev/null
grep -qE "\bcommit\b" "$EV" && pass "the stream delivered a commit event" || { fail "no commit event in stream"; sed 's/^/    /' "$EV"; }
grep -qE "ev-commit-50" "$EV" && pass "the commit event carried the comment" || fail "commit event lacked the comment"
grep -qE "\broute\b" "$EV" && pass "the stream delivered a route event (RIB best-path change)" || { fail "no route event in stream"; sed 's/^/    /' "$EV"; }

section "-filter commit restricts the stream to commit events only"
EV2="$RUNDIR/ev2.log"
timeout 7 "$TERACTL" -socket "$SOCK" events -filter commit >"$EV2" 2>&1 & EV2PID=$!; _PIDS+=("$EV2PID")
sleep 1.0
rc "$SOCK" set routing table main route 10.6.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
rc "$SOCK" commit -comment ev-filter-50 >/dev/null 2>&1
sleep 0.5
rc "$SOCK" rib add bgp 10.10.0.0/24 10.1.0.2 >/dev/null 2>&1   # a route event that must be filtered out
sleep 1.0
kill $EV2PID 2>/dev/null; wait $EV2PID 2>/dev/null
grep -qE "ev-filter-50" "$EV2" && pass "the filtered stream still delivered the commit event" || fail "filtered stream missed the commit"
if grep -qE "\broute\b" "$EV2"; then fail "the -filter commit stream wrongly included a route event"; else pass "the route event was filtered out (only commit delivered)"; fi

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
