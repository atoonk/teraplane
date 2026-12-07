#!/usr/bin/env bash
# 373 — Port Control Protocol (RFC 6887) MAP against the CGNAT: a subscriber asks
# the gateway for an external port, gets one from its pool, is reachable from
# the internet on it, refreshes it, and gives it back.
#
# What it pins:
#   * ANNOUNCE answers with the epoch; MAP grants the suggested external port
#     from the subscriber's paired pool address, lifetime clamped to the
#     configured range
#   * the mapping WORKS: an unsolicited packet from the WAN to the external
#     port lands on the subscriber (pcap on the subscriber, the only proof that
#     counts), and the subscriber's own traffic from that socket leaves on the
#     same external port (one mapping, both directions)
#   * refresh keeps the port; a wrong nonce is NOT_AUTHORIZED; lifetime 0
#     deletes; a never-used port stops admitting inbound once deleted
#   * a commit that only touches the pcp block keeps every lease
#   * removing the pcp block releases every lease and the port it pinned;
#     adding it back serves again
#   * `show nat pcp`, `show nat pcp statistics`, `clear nat pcp`, and the
#     pinned port is counted against the subscriber in `show nat subscribers`
#
#   sub 100.64.0.10 — e373i (nat inside, 100.64.0.1) teraplane e373w (nat outside, 203.0.113.1/30) — wan 203.0.113.2
#                     pool 198.51.100.64/29, routed to the router
source "$(dirname "$0")/../lib/common.sh"
T=e373
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
PCPC="$BIN/pcpc"
( cd "$REPO" && go build -o "$PCPC" ./test/pcp/pcpc ) || { echo "FATAL: pcpc build failed"; exit 2; }

# pcp <args...>: run the client from the subscriber namespace; output lands in
# $OUT, the exit code in $RC. Labs test RC first, fields second.
pcp() {
    OUT=$(innns $T-sub "$PCPC" -server 100.64.0.1 -timeout 2s "$@" 2>&1); RC=$?
}
field() { echo "$OUT" | sed -n "s/^$1=//p" | head -1; }
leases() { # total leases from the API
    rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("total", -1))
except Exception: print(-1)' 2>/dev/null || echo -1
}
lease_ext() { # external of the lease for internal port $1
    rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c "import json,sys
try:
    for l in json.load(sys.stdin).get('leases') or []:
        if l['internal'].endswith(':$1'): print(l['external']); break
except Exception: pass" 2>/dev/null
}
stat() { # group name -> count
    rc "$SOCK" -json show nat pcp statistics 2>/dev/null | python3 -c "import json,sys
try:
    d = json.load(sys.stdin)
    for r in d.get('$1') or []:
        if r['name'] == '$2': print(r['count']); break
    else: print(0)
except Exception: print(-1)" 2>/dev/null || echo -1
}
subports() {
    rc "$SOCK" -json show nat subscribers 100.64.0.10 2>/dev/null | python3 -c 'import json,sys
try:
    s = json.load(sys.stdin).get("subscribers") or []
    print(s[0]["ports"] if s else 0)
except Exception: print(-1)' 2>/dev/null || echo -1
}

section "Topology (one subscriber behind a public pool)"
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
    cgnat subs {
        from 100.64.0.0/10;
        pool public;
        max-ports-per-subscriber 8;
    }
    pcp {
        lifetime { minimum 120; maximum 600; }
        max-mappings-per-subscriber 4;
    }
    timeouts { udp 30; }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-sub ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "the pcp block is in the running config and the server is up"
expect_show "the pcp block is present" "$SOCK" "pcp" -- show config
expect_show "show nat pcp reports an empty lease table" "$SOCK" "0 leases" -- show nat pcp

section "ANNOUNCE"
pcp -op announce
[ "$RC" = 0 ] && pass "ANNOUNCE was answered" || { fail "ANNOUNCE got no reply (rc=$RC): $OUT"; }
[ "$(field result)" = SUCCESS ] && pass "result SUCCESS" || fail "result $(field result)"
e1=$(field epoch); info "epoch ${e1:-?}"

section "MAP: udp 5000, suggested external port 40000, lifetime 300"
pcp -op map -proto udp -iport 5000 -eport 40000 -lifetime 300
[ "$RC" = 0 ] && pass "MAP was answered" || fail "MAP got no reply (rc=$RC): $OUT"
[ "$(field result)" = SUCCESS ] && pass "result SUCCESS" || fail "result $(field result)"
NONCE=$(field nonce); EXT=$(field ext)
info "granted ${EXT:-?} for ${LIFE:-$(field lifetime)}s, nonce ${NONCE:-?}"
[ "$(field lifetime)" = 300 ] && pass "the requested lifetime was granted as is (inside the range)" \
    || fail "lifetime $(field lifetime), wanted 300"
case "$EXT" in
    198.51.100.6[4-9]:40000|198.51.100.7[01]:40000) pass "the suggested port was granted on a pool address" ;;
    *) fail "external is '$EXT', wanted a pool address on port 40000" ;;
esac
EXTIP=${EXT%%:*}
[ "$(leases)" = 1 ] && pass "show nat pcp lists one lease" || fail "show nat pcp lists $(leases) leases"
expect_show "the lease names the subscriber and the port" "$SOCK" "100.64.0.10:5000" -- show nat pcp
[ "$(subports)" = 1 ] && pass "the pinned port counts against the subscriber's port quota" \
    || fail "subscriber holds $(subports) ports, wanted 1"

section "the mapping admits unsolicited inbound traffic from the internet"
# A packet from a WAN host that the subscriber has never talked to. The pcap on
# the subscriber's interface is the evidence; the session table is only intent.
CAP="$RUNDIR/sub-in.pcap"; capture $T-sub eth0 "udp port 5000" "$CAP"
innns $T-wan bash -c "echo knock | timeout 2 nc -u -w1 -p 33333 $EXTIP 40000" >/dev/null 2>&1 || true
sleep 0.3; stop_capture
pcap_has "the WAN packet reached the subscriber on its internal port" "$CAP" "203\.0\.113\.2\.33333 > 100\.64\.0\.10\.5000"

section "the subscriber's own traffic from that socket uses the same external port"
CAP2="$RUNDIR/wan-out.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP2"
innns $T-sub bash -c "echo hi | timeout 2 nc -u -w1 -p 5000 203.0.113.2 9999" >/dev/null 2>&1 || true
sleep 0.3; stop_capture
pcap_has "outbound from 100.64.0.10:5000 leaves as ${EXTIP}:40000" "$CAP2" "${EXTIP//./\\.}\.40000 > 203\.0\.113\.2\.9999"

section "refresh keeps the port; the lifetime is clamped to the maximum"
pcp -op map -proto udp -iport 5000 -eport 40000 -lifetime 9999 -nonce "$NONCE"
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "refresh answered SUCCESS" || fail "refresh: rc=$RC $(field result)"
[ "$(field ext)" = "$EXT" ] && pass "the external endpoint did not move" || fail "external moved to $(field ext)"
[ "$(field lifetime)" = 600 ] && pass "lifetime clamped to the configured maximum (600)" || fail "lifetime $(field lifetime)"
[ "$(stat leases refreshed)" -ge 1 ] && pass "statistics count the refresh" || fail "refreshed=$(stat leases refreshed)"

section "a wrong nonce cannot touch the mapping"
pcp -op map -proto udp -iport 5000 -eport 40000 -lifetime 0 -nonce 000000000000000000000000
[ "$RC" = 0 ] && [ "$(field result)" = NOT_AUTHORIZED ] && pass "delete with a foreign nonce is NOT_AUTHORIZED" \
    || fail "rc=$RC result=$(field result)"
[ "$(leases)" = 1 ] && pass "the lease survived" || fail "the lease was removed by an unauthorised delete"
[ "$(stat refusals nonce-mismatch)" -ge 1 ] && pass "the nonce mismatch is counted" || fail "nonce-mismatch not counted"

section "a short lifetime is raised to the minimum"
pcp -op map -proto tcp -iport 8080 -lifetime 5
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "tcp 8080 mapped" || fail "rc=$RC result=$(field result)"
[ "$(field lifetime)" = 120 ] && pass "lifetime raised to the configured minimum (120)" || fail "lifetime $(field lifetime)"
N2=$(field nonce); EXT2=$(field ext)
[ "$(leases)" = 2 ] && pass "two leases now" || fail "$(leases) leases"

section "a commit that only edits the pcp block keeps the leases"
sed 's/max-mappings-per-subscriber 4;/max-mappings-per-subscriber 6;/' "$RUNDIR/teraplane.conf" >"$RUNDIR/teraplane2.conf"
rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment "pcp-only edit" >/dev/null 2>&1
sleep 0.5
expect_show "the edit landed" "$SOCK" "max-mappings-per-subscriber 6" -- show config
[ "$(leases)" = 2 ] && pass "both leases survived the commit" || fail "$(leases) leases after the commit"
[ "$(lease_ext 5000)" = "$EXT" ] && pass "the udp lease still holds ${EXT}" || fail "udp lease is now '$(lease_ext 5000)'"

section "lifetime 0 deletes; a port nobody used stops admitting inbound"
# The tcp mapping never carried traffic, so once the pin is gone nothing keeps
# the mapping alive and the port is closed. (A mapping with live sessions stays
# reachable until they idle out: the pin is released, the traffic is not
# forgotten; docs/DESIGN-PCP.md.)
pcp -op map -proto tcp -iport 8080 -lifetime 0 -nonce "$N2"
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && [ "$(field lifetime)" = 0 ] && pass "delete answered SUCCESS with lifetime 0" \
    || fail "rc=$RC result=$(field result) lifetime=$(field lifetime)"
[ "$(leases)" = 1 ] && pass "one lease left" || fail "$(leases) leases after the delete"
CAP3="$RUNDIR/sub-tcp.pcap"; capture $T-sub eth0 "tcp port 8080" "$CAP3"
innns $T-wan timeout 2 nc -z -w1 "${EXT2%%:*}" "${EXT2##*:}" >/dev/null 2>&1 || true
sleep 0.3; stop_capture
pcap_lacks "no SYN reaches the subscriber on the released port" "$CAP3" "100\.64\.0\.10\.8080"
[ "$(subports)" = 1 ] && pass "the released port no longer counts against the subscriber" \
    || fail "subscriber holds $(subports) ports after the delete, wanted 1"

section "lease lifetime counts down"
r1=$(rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["leases"][0]["remainingSecs"])' 2>/dev/null)
sleep 2
r2=$(rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["leases"][0]["remainingSecs"])' 2>/dev/null)
info "remaining ${r1:-?}s then ${r2:-?}s"
[ -n "$r1" ] && [ -n "$r2" ] && [ "$r2" -lt "$r1" ] && [ "$r1" -le 600 ] && pass "remaining lifetime decreases toward expiry" \
    || fail "remaining did not count down (${r1:-?} -> ${r2:-?})"

section "show nat pcp statistics"
expect_show "requests are broken down by opcode" "$SOCK" "map" -- show nat pcp statistics
expect_show "replies are broken down by result" "$SOCK" "NOT_AUTHORIZED" -- show nat pcp statistics
[ "$(stat opcodes announce)" -ge 1 ] && pass "announce counted" || fail "announce=$(stat opcodes announce)"
[ "$(stat leases created)" -ge 2 ] && pass "created counted" || fail "created=$(stat leases created)"
[ "$(stat leases deleted)" -ge 1 ] && pass "deleted counted" || fail "deleted=$(stat leases deleted)"

section "show nat carries the PCP headline"
expect_show "show nat reports the lease count" "$SOCK" "\"pcp\"" -- -json show nat

section "clear nat pcp"
if rc "$SOCK" clear nat pcp >/dev/null 2>&1; then fail "clear nat pcp without -all/-inside was accepted"; else pass "clear nat pcp refuses without -all or -inside"; fi
out=$(rc "$SOCK" clear nat pcp -inside 100.64.0.10 2>&1); rc_=$?
[ "$rc_" = 0 ] && echo "$out" | grep -q "cleared 1" && pass "clear nat pcp -inside removed the subscriber's lease" || fail "clear: rc=$rc_ $out"
[ "$(leases)" = 0 ] && pass "no leases remain" || fail "$(leases) leases remain"
pcp -op announce
e2=$(field epoch); info "epoch after clear: ${e2:-?} (was ${e1:-?} at start)"
[ -n "$e2" ] && [ "$e2" -le 2 ] && pass "the epoch restarted so clients re-request" || fail "epoch did not restart (${e2:-?})"

section "removing the pcp block releases every lease and its port"
if rc "$SOCK" clear nat pcp -inside 100.64.0.10 -all >/dev/null 2>&1; then fail "clear nat pcp -inside with -all was accepted"; else pass "clear nat pcp refuses -inside together with -all"; fi
# Start from nothing: the sessions the earlier traffic made would hold their
# ports on their own timers and hide what the pin does.
rc "$SOCK" clear nat sessions -inside 100.64.0.10 >/dev/null 2>&1
pcp -op map -proto udp -iport 5000 -eport 40000 -lifetime 300
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "a fresh lease for udp/5000" || fail "rc=$RC $(field result)"
[ "$(subports)" = 1 ] && pass "the subscriber holds its one pinned port" || fail "subscriber holds $(subports) ports"
# A commit rewrites the file the daemon was started from with the running
# config, so the pcp version has to be kept under another name to come back.
cp "$RUNDIR/teraplane.conf" "$RUNDIR/teraplane-pcp.conf"
sed '/^    pcp {/,/^    }/d' "$RUNDIR/teraplane.conf" >"$RUNDIR/teraplane-nopcp.conf"
rc "$SOCK" config load "$RUNDIR/teraplane-nopcp.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment "pcp removed" >/dev/null 2>&1
sleep 0.5
pcp -op announce
[ "$RC" = 2 ] && pass "the server is gone: ANNOUNCE gets no reply" || fail "ANNOUNCE was answered after removal: rc=$RC $OUT"
# The mapping was created by PCP alone (no session ever used it), so releasing
# the pin frees the port at once. A leaked pin would hold it forever.
[ "$(subports)" = 0 ] && pass "the pinned port was released with the lease" || fail "subscriber still holds $(subports) ports after pcp was removed"
rc "$SOCK" config load "$RUNDIR/teraplane-pcp.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment "pcp back" >/dev/null 2>&1
sleep 0.5
pcp -op map -proto udp -iport 5000 -eport 40000 -lifetime 300
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && [ "$(field extport)" = 40000 ] && pass "pcp re-added: the same port is granted again" || fail "rc=$RC $(field result) extport=$(field extport)"
rc "$SOCK" clear nat pcp -all >/dev/null 2>&1

section "sanity"
expect_show "the NAT store is consistent after pin and unpin" "$SOCK" "^ok" -- show nat consistency
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
