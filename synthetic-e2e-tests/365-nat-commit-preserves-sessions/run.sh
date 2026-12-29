#!/usr/bin/env bash
# 365 — a commit that TOUCHES the nat section must not flush unrelated NAT sessions. Scenario 122
# covers the easy case (a commit that doesn't mention NAT at all, where the runner never calls
# SetNAT). This covers the case that used to break every connection on the box: adding a NAT rule,
# or retuning a timeout, re-pushed the NAT program AND rebuilt the shared session store from
# scratch. M0 (docs/DESIGN-CGNAT.md) keys the store on the port space it owns — the masquerade
# external addresses and the cgnat pools — so anything that leaves that unchanged reuses the
# store, external port and all. (Port-forward reservations are no longer part of the key: they
# are made on the live store, see scenario 463.)
#
# Also exercises the rest of the M0 operator surface on a live daemon: configurable timeouts,
# session filters, and `clear nat sessions`.
#
#   inside 10.0.0.10 ─ e365i (nat inside) teraplane e365w (nat outside) ─ wan 203.0.113.2
#   masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e365
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

# flow prints the inside address:identifier of the one icmp session 10.0.0.10 has
# (empty if it has none, or more than one): the continuous ping, asked while it
# is the only flow. extport prints the external port of THAT session (empty if
# it is gone). It was the port of the first session listed: the one-off pings
# of this lab open sessions of their own from the same host, with the next
# external port, and the listing has no order, so about every second run read
# the other session's port and called the flow disturbed.
sessfield() { # <field wanted> [<inside to match>]
    rc "$SOCK" -json show nat sessions -inside 10.0.0.10 -proto icmp 2>/dev/null | python3 -c '
import json, sys
want, inside = sys.argv[1], sys.argv[2]
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
ss = d if isinstance(d, list) else (d.get("sessions") or [])
if inside:
    ss = [s for s in ss if s.get("inside") == inside]
if len(ss) != 1:
    sys.exit()
v = ss[0].get(want, "")
print(v.rsplit(":", 1)[1] if want == "external" and ":" in v else v)
' "$1" "${2:-}" 2>/dev/null
}
flow() { sessfield inside; }
extport() { [ -n "$FLOW" ] && sessfield external "$FLOW"; }
sesscount() {
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("sessActive", 0))
except Exception:
    print(0)
' 2>/dev/null || echo 0
}

section "Topology"
nsadd $T-in; nsadd $T-wan
vlink ${T}i $T-in eth0; vlink ${T}w $T-wan eth0
innns $T-in ip addr add 10.0.0.10/24 dev eth0; innns $T-in ip route add default via 10.0.0.1
innns $T-wan ip addr add 203.0.113.2/30 dev eth0; innns $T-wan ip route add default via 203.0.113.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24;    nat inside; }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    masquerade lan { from 10.0.0.0/24; to 203.0.113.1; }
    timeouts { tcp-established 7440; udp 120; icmp 30; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "configured timeouts reach the dataplane"
expect_show "tcp-established 7440 is in effect" "$SOCK" "7440" -- show nat
expect_show "udp 120 is in effect" "$SOCK" "udp 120" -- show nat
expect_show "icmp 30 is in effect" "$SOCK" "icmp 30" -- show nat

section "establish a continuous masqueraded flow"
innns $T-in ping -i0.2 -q 203.0.113.2 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
sleep 1.0
FLOW=$(flow)
p0=$(extport)
info "external port for 10.0.0.10 before the commit: ${p0:-none} (its session: ${FLOW:-none})"
[ -n "$p0" ] && pass "a masquerade session exists for the live flow" || fail "no masquerade session was created"

section "commit a change INSIDE the nat section (add an unrelated static-nat rule)"
rc "$SOCK" set nat static-nat other internal 10.0.0.99 >/dev/null 2>&1
rc "$SOCK" set nat static-nat other external 198.51.100.99 >/dev/null 2>&1
rc "$SOCK" commit -comment "add-unrelated-nat-rule" >/dev/null 2>&1
sleep 0.5
p1=$(extport)
info "external port after the NAT-touching commit: ${p1:-none}"
[ -n "$p1" ] && [ "$p1" = "$p0" ] && pass "the session kept its external port across a NAT rule add ($p0)" \
    || fail "the session was flushed or re-allocated by a NAT rule add ($p0 -> ${p1:-none})"
expect_ping "the flow still reaches the WAN" $T-in 203.0.113.2

section "commit a timeout change under the live flow"
rc "$SOCK" set nat timeouts udp 60 >/dev/null 2>&1
rc "$SOCK" commit -comment "retune-udp-timeout" >/dev/null 2>&1
sleep 0.5
p2=$(extport)
[ -n "$p2" ] && [ "$p2" = "$p0" ] && pass "the session survived a timeout retune ($p0)" \
    || fail "retuning a timeout disturbed the session ($p0 -> ${p2:-none})"
expect_show "the new udp timeout is live" "$SOCK" "udp 60" -- show nat

section "session filters"
expect_show "filtering by inside address finds the flow" "$SOCK" "10.0.0.10" -- show nat sessions -inside 10.0.0.10
expect_show "filtering by protocol finds the icmp flow" "$SOCK" "icmp" -- show nat sessions -proto icmp
if rc "$SOCK" show nat sessions -inside 10.0.0.99 2>/dev/null | grep -q "10.0.0.10"; then
    fail "a filter for a different inside host returned the wrong session"
else
    pass "a filter that matches nothing returns nothing"
fi
if rc "$SOCK" -json show nat sessions -limit 1 2>/dev/null | grep -q '"matched"'; then
    pass "the session listing reports how many matched"
else
    fail "the session listing has no matched count"
fi

section "pool utilization is visible"
expect_show "port usage for the masquerade address is reported" "$SOCK" "POOL 203.0.113.1" -- show nat

section "clear nat sessions"
# the unfiltered form must refuse without -all: it drops every connection on the box
if rc "$SOCK" clear nat sessions >/dev/null 2>&1; then
    fail "clear nat sessions cleared everything without -all"
else
    pass "clear nat sessions refuses to clear everything without -all"
fi
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
sleep 0.3
before=$(sesscount)
rc "$SOCK" clear nat sessions -inside 10.0.0.10 >/dev/null 2>&1
after=$(sesscount)
info "sessions before clear: $before, after: $after"
[ "${after:-1}" -lt "${before:-0}" ] && pass "clearing one inside host removed its sessions ($before -> $after)" \
    || fail "clear did not remove the host's sessions ($before -> $after)"

section "traffic still works after the clear (a new session is created)"
expect_ping "the inside host can reach the WAN again" $T-in 203.0.113.2

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
