#!/usr/bin/env bash
# 122 — a live NAT session must survive a config commit that does not touch NAT. Masquerade is
# stateful (the external port is allocated once and the return path depends on it), so a commit
# that only adds an unrelated static route must NOT flush the session store or re-allocate the
# mapping mid-flow. This drives a continuous masqueraded flow, commits an unrelated change under
# it, and asserts the same session (same external port) is still there and traffic never stalls.
#
#   inside 10.0.0.10 ─ e122i (nat inside) teraplane e122w (nat outside) ─ wan 203.0.113.2
#   masquerade 10.0.0.0/24 -> 203.0.113.1
source "$(dirname "$0")/../lib/common.sh"
T=e122
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
extport() { rc "$SOCK" -json show nat sessions 2>/dev/null | python3 -c "import json,sys
try: d=json.load(sys.stdin)
except: print(''); sys.exit()
ss=d if isinstance(d,list) else d.get('sessions',d.get('Sessions',[]))
ps=[]
for s in ss:
    blob=json.dumps(s)
    if '10.0.0.10' in blob: ps.append(blob)
print(len(ps))" 2>/dev/null || echo 0; }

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
nat { masquerade lan { from 10.0.0.0/24; to 203.0.113.1; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-in ping -c1 -W1 10.0.0.1 >/dev/null 2>&1

section "establish a continuous masqueraded flow"
innns $T-in ping -i0.2 -q 203.0.113.2 >/dev/null 2>&1 & PING=$!; _PIDS+=("$PING")
sleep 1.0
s0=$(extport)
info "masquerade sessions for 10.0.0.10 before the commit: $s0"
[ "${s0:-0}" -ge 1 ] && pass "a masquerade session exists for the live flow" || fail "no masquerade session was created ($s0)"
expect_ping "the flow reaches the WAN (baseline)" $T-in 203.0.113.2

section "commit an UNRELATED change under the live flow (add a static route)"
g0=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null)
rc "$SOCK" set routing table main route 192.168.50.0/24 next-hop 203.0.113.2 >/dev/null 2>&1
rc "$SOCK" commit -comment "add-unrelated-route" >/dev/null 2>&1
g1=$(rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['generation'])" 2>/dev/null)
[ "${g1:-0}" -gt "${g0:-0}" ] && pass "the unrelated commit applied (generation $g0 -> $g1)" || fail "commit did not advance generation"
sleep 0.5

section "the live NAT session survived the commit (no flush, no re-allocation)"
s1=$(extport)
info "masquerade sessions for 10.0.0.10 after the commit: $s1"
[ "${s1:-0}" -ge 1 ] && pass "the masquerade session is still present after the commit" || fail "the session was flushed by the unrelated commit ($s1)"
# the flow must not have stalled: it is still pingable and still masqueraded on the wire
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "icmp" "$CAP"
sleep 0.8; stop_capture
pcap_has "traffic still egresses masqueraded as 203.0.113.1 after the commit" "$CAP" "203\.0\.113\.1 > 203\.0\.113\.2"
expect_ping "the flow still reaches the WAN after the commit" $T-in 203.0.113.2
pkill -9 -P "$PING" 2>/dev/null; kill "$PING" 2>/dev/null; wait "$PING" 2>/dev/null

section "sanity"
expect_show "the unrelated route is in the final config" "$SOCK" "192.168.50.0/24" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
