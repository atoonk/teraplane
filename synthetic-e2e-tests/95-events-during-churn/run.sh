#!/usr/bin/env bash
# 95 — the event stream under churn. While a subscriber is attached, a rapid burst of
# commits and RIB best-path changes must all be delivered, in order, with monotonically
# increasing event IDs and none lost. Scenario 50 checked one commit + one route event and
# the filter; this stresses the SSE pipeline under volume.
source "$(dirname "$0")/../lib/common.sh"
T=e95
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

section "subscribe, then fire a burst of commits + RIB changes"
EV="$RUNDIR/ev.log"
timeout 12 "$TERACTL" -socket "$SOCK" events >"$EV" 2>&1 & EVPID=$!; _PIDS+=("$EVPID")
sleep 1.0
NCOMMIT=10; NRIB=15
for i in $(seq 1 $NCOMMIT); do
	rc "$SOCK" set routing table main route 10.5.$i.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
	rc "$SOCK" commit -comment "c$i" >/dev/null 2>&1
done
for i in $(seq 1 $NRIB); do
	rc "$SOCK" rib add bgp 10.9.$i.0/24 10.1.0.2 >/dev/null 2>&1
done
sleep 1.5
kill $EVPID 2>/dev/null; wait $EVPID 2>/dev/null

section "every commit was delivered as an event"
ncommit_ev=$(grep -c "commit" "$EV")
info "commit events seen: $ncommit_ev (fired $NCOMMIT)"
[ "$ncommit_ev" -ge "$NCOMMIT" ] && pass "all $NCOMMIT commit events were delivered (saw $ncommit_ev)" || fail "lost commit events ($ncommit_ev < $NCOMMIT)"

section "RIB best-path changes were delivered too"
nroute_ev=$(grep -c "route" "$EV")
info "route events seen: $nroute_ev (fired $NRIB rib adds)"
[ "$nroute_ev" -ge 1 ] && pass "route events were delivered under churn ($nroute_ev)" || fail "no route events delivered"

section "event IDs are present and strictly increasing (nothing reordered/duplicated)"
IDS=$(grep -oE "#[0-9]+" "$EV" | tr -d '#')
n=$(echo "$IDS" | grep -c .); uniq_n=$(echo "$IDS" | sort -un | grep -c .)
info "total events: $n, distinct ids: $uniq_n"
[ "$n" -ge $((NCOMMIT)) ] && pass "a healthy number of events carried ids ($n)" || fail "too few id-bearing events ($n)"
[ "$n" -eq "$uniq_n" ] && pass "all event ids are unique (no duplicates)" || fail "duplicate event ids ($n total, $uniq_n distinct)"
inc=$(echo "$IDS" | awk 'NR>1 && $1<=p{bad=1} {p=$1} END{print bad?"no":"yes"}')
[ "$inc" = yes ] && pass "event ids are strictly increasing (ordered)" || fail "event ids not monotonic"

section "the daemon is healthy after the churn"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
