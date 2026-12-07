#!/usr/bin/env bash
# 374 — PCP PEER and ANNOUNCE, and the wire-level refusals. PEER is the opcode
# a client uses to learn (and keep) the external port an existing outbound flow
# already has; ANNOUNCE is how it learns the server lost state.
#
# What it pins:
#   * PEER on a live outbound UDP flow returns the SAME external port the
#     traffic is already using (the mapping is adopted, not duplicated), and
#     once pinned it survives the idle sweep that would otherwise reap it
#   * PEER with no prior traffic creates the mapping, like MAP
#   * ANNOUNCE: the epoch grows monotonically, and restarts after
#     `clear nat sessions -all` (the RFC's "state lost, re-request" signal)
#   * the wire refusals of RFC 6887 section 8.2: an unknown opcode is
#     UNSUPP_OPCODE, the FILTER option is UNSUPP_OPTION (deliberately not
#     implemented), version 1 is UNSUPP_VERSION, an unknown optional option is
#     ignored, an unknown mandatory one refused, and a truncated header or a
#     response-bit packet is dropped without a reply
#
#   sub 100.64.0.10 — e374i (nat inside, 100.64.0.1) teraplane e374w (nat outside) — wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e374
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
PCPC="$BIN/pcpc"
( cd "$REPO" && go build -o "$PCPC" ./test/pcp/pcpc ) || { echo "FATAL: pcpc build failed"; exit 2; }

pcp() { OUT=$(innns $T-sub "$PCPC" -server 100.64.0.1 -timeout 2s "$@" 2>&1); RC=$?; }
field() { echo "$OUT" | sed -n "s/^$1=//p" | head -1; }
extfor() { # external for the session from inside port $1
    rc "$SOCK" -json show nat sessions -inside 100.64.0.10 -proto udp 2>/dev/null | python3 -c "import json,sys
try:
    for s in json.load(sys.stdin).get('sessions') or []:
        if s.get('inside','').endswith(':$1'): print(s.get('external','')); break
except Exception: pass" 2>/dev/null
}
leases() {
    rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("total", -1))
except Exception: print(-1)' 2>/dev/null || echo -1
}
stat() {
    rc "$SOCK" -json show nat pcp statistics 2>/dev/null | python3 -c "import json,sys
try:
    d = json.load(sys.stdin)
    for r in d.get('$1') or []:
        if r['name'] == '$2': print(r['count']); break
    else: print(0)
except Exception: print(-1)" 2>/dev/null || echo -1
}

section "Topology"
nsadd $T-sub; nsadd $T-wan
vlink ${T}i $T-sub eth0
innns $T-sub ip addr add 100.64.0.10/24 dev eth0
innns $T-sub ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs { from 100.64.0.0/10; pool public; }
    pcp { lifetime { minimum 120; maximum 3600; } }
    timeouts { udp 10; }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-sub ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "PEER adopts the external port of a live outbound flow"
# The subscriber talks first (a UDP flow to the WAN host), which gives it a
# dynamic mapping. PEER for that socket must return the port the flow is on.
innns $T-sub bash -c "echo hi | timeout 2 nc -u -w1 -p 6000 203.0.113.2 9999" >/dev/null 2>&1 || true
sleep 0.3
EXT0=$(extfor 6000); info "the flow from :6000 is translated to ${EXT0:-none}"
[ -n "$EXT0" ] && pass "the outbound flow has a dynamic mapping" || fail "no session for the outbound flow"
pcp -op peer -proto udp -iport 6000 -peer 203.0.113.2:9999 -lifetime 600
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "PEER answered SUCCESS" || fail "PEER: rc=$RC result=$(field result)"
[ -n "$EXT0" ] && [ "$(field ext)" = "$EXT0" ] && pass "PEER returned the port the traffic already uses (${EXT0})" \
    || fail "PEER returned $(field ext), the flow uses ${EXT0:-none}"
[ "$(stat leases adopted)" = 1 ] && pass "statistics count the mapping as adopted, not created" \
    || fail "adopted=$(stat leases adopted) created=$(stat leases created)"
expect_show "show nat pcp shows the peer lease with its remote" "$SOCK" "peer.*udp.*100.64.0.10:6000.*203.0.113.2:9999" -- show nat pcp
NONCE=$(field nonce)

section "the pinned mapping outlives the idle sweep"
# udp idle timeout is 10s (the minimum). Without the pin the mapping is reaped with its last
# session; with it the port stays the subscriber's, so inbound still lands.
sleep 13
CAP="$RUNDIR/sub.pcap"; capture $T-sub eth0 "udp port 6000" "$CAP"
innns $T-wan bash -c "echo knock | timeout 2 nc -u -w1 -p 44444 ${EXT0%%:*} ${EXT0##*:}" >/dev/null 2>&1 || true
sleep 0.3; stop_capture
pcap_has "inbound to the pinned port still reaches 100.64.0.10:6000 after the sessions idled out" "$CAP" \
    "203\.0\.113\.2\.44444 > 100\.64\.0\.10\.6000"
pcp -op peer -proto udp -iport 6000 -peer 203.0.113.2:9999 -lifetime 0 -nonce "$NONCE"
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "PEER lifetime 0 released it" || fail "release: rc=$RC $(field result)"

section "PEER without prior traffic creates the mapping"
pcp -op peer -proto tcp -iport 7000 -peer 203.0.113.2:443 -lifetime 600
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "PEER created a mapping" || fail "PEER: rc=$RC $(field result)"
[ "$(stat leases created)" -ge 1 ] && pass "counted as created" || fail "created=$(stat leases created)"

section "ANNOUNCE: the epoch is monotonic while state is kept"
pcp -op announce; e1=$(field epoch)
sleep 2
pcp -op announce; e2=$(field epoch)
info "epoch ${e1:-?} then ${e2:-?}"
[ -n "$e1" ] && [ -n "$e2" ] && [ "$e2" -ge $((e1 + 1)) ] && [ "$e2" -le $((e1 + 4)) ] && pass "the epoch advances with wall time" \
    || fail "epoch did not advance as expected (${e1:-?} -> ${e2:-?})"

section "ANNOUNCE: clear nat sessions -all restarts the epoch and drops the leases"
sleep 3
rc "$SOCK" clear nat sessions -all >/dev/null 2>&1
pcp -op announce; e3=$(field epoch)
info "epoch after clear: ${e3:-?}"
[ -n "$e3" ] && [ "$e3" -lt "${e2:-0}" ] && pass "the epoch restarted (clients will re-request)" || fail "epoch ${e3:-?} did not restart"
[ "$(leases)" = 0 ] && pass "the leases went with the sessions" || fail "$(leases) leases survived clear nat sessions"
[ "$(stat leases cleared)" -ge 1 ] && pass "counted as cleared" || fail "cleared=$(stat leases cleared)"

section "wire refusals (RFC 6887 section 8.2)"
# Every raw frame below is a valid 24-byte header (version 2, client IP
# ::ffff:100.64.0.10) followed by what the case needs. Opcode byte is [1].
HDR_TAIL="0000""00000258""00000000""00000000""0000ffff""6440000a"   # reserved, lifetime 600, client ip
MAPBODY="000102030405060708090a0b""11000000""1388""0000""00000000000000000000000000000000"
pcp -raw "02""03""$HDR_TAIL"
[ "$RC" = 0 ] && [ "$(field result)" = UNSUPP_OPCODE ] && pass "opcode 3 is UNSUPP_OPCODE" || fail "opcode 3: rc=$RC $(field result)"
pcp -raw "01""01""$HDR_TAIL""$MAPBODY"
[ "$RC" = 0 ] && [ "$(field result)" = UNSUPP_VERSION ] && pass "version 1 is UNSUPP_VERSION" || fail "version 1: rc=$RC $(field result)"
# FILTER option (code 3, 20 bytes: reserved, prefix-length, remote port, remote ip)
pcp -raw "02""01""$HDR_TAIL""$MAPBODY""03000014""00200000""00000000000000000000ffffcb000702"
[ "$RC" = 0 ] && [ "$(field result)" = UNSUPP_OPTION ] && pass "the FILTER option is UNSUPP_OPTION" || fail "FILTER: rc=$RC $(field result)"
# unknown mandatory option (code 100, no data)
pcp -raw "02""01""$HDR_TAIL""$MAPBODY""64000000"
[ "$RC" = 0 ] && [ "$(field result)" = UNSUPP_OPTION ] && pass "an unknown mandatory option (100) is UNSUPP_OPTION" || fail "opt 100: rc=$RC $(field result)"
# unknown optional option (code 200, no data): ignored, the MAP succeeds
pcp -raw "02""01""$HDR_TAIL""$MAPBODY""c8000000"
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "an unknown optional option (200) is ignored" || fail "opt 200: rc=$RC $(field result)"
# a MAP whose body is short by four bytes
pcp -raw "02""01""$HDR_TAIL""${MAPBODY:0:64}"
[ "$RC" = 0 ] && [ "$(field result)" = MALFORMED_REQUEST ] && pass "a MAP with a truncated body is MALFORMED_REQUEST" || fail "short MAP: rc=$RC $(field result)"
# a truncated header: silently dropped (no reply at all)
pcp -raw "02""01""0000""00000258"
[ "$RC" = 2 ] && pass "a truncated header gets no reply" || fail "truncated header: rc=$RC $OUT"
# the response bit set: silently dropped, so the server never answers itself
pcp -raw "02""81""$HDR_TAIL""$MAPBODY"
[ "$RC" = 2 ] && pass "a packet with the R bit set gets no reply" || fail "R bit: rc=$RC $OUT"
[ "$(stat drops short)" -ge 2 ] && pass "the silent drops are counted" || fail "short=$(stat drops short)"
[ "$(stat responses UNSUPP_OPCODE)" -ge 1 ] && [ "$(stat responses UNSUPP_OPTION)" -ge 2 ] && pass "the refusals are counted by result" \
    || fail "UNSUPP_OPCODE=$(stat responses UNSUPP_OPCODE) UNSUPP_OPTION=$(stat responses UNSUPP_OPTION)"

section "sanity"
expect_show "the NAT store is consistent" "$SOCK" "^ok" -- show nat consistency
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
