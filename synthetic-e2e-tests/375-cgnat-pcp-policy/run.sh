#!/usr/bin/env bash
# 375 — the PCP security controls. RFC 6887 has no authentication, so
# everything that stops a client from hurting its neighbours is server policy.
# Each control here is driven to its refusal, and each refusal is counted.
#
# What it pins:
#   * a request from the internet side is dropped, never answered (the server
#     is not a reflector), and counted as not-inside
#   * the PCP Client IP must be the packet's source (ADDRESS_MISMATCH)
#   * an inside host that matches no cgnat rule is dropped (not-subscriber)
#   * THIRD_PARTY is UNSUPP_OPTION until `third-party` is configured; then a
#     subscriber may open ports for a neighbour in the same rule, and still
#     not for a host outside it, nor for the gateway's own address or the subnet's network address
#   * a cgnat rule with `filtering address-dependent` is refused at commit
#     while pcp is configured: its mappings could never admit anything
#   * `filter <acl>` decides what may be requested in the ACL language the
#     operator already has: tcp/25 is NOT_AUTHORIZED, tcp/8080 is granted
#   * `max-mappings-per-subscriber` and the cgnat `max-ports-per-subscriber`
#     both refuse with USER_EX_QUOTA
#   * PREFER_FAILURE turns "a different port" into CANNOT_PROVIDE_EXTERNAL
#   * the per-client rate limit drops a flood and counts it
#   * under `mode deterministic` and under dynamic port blocks the granted
#     port falls inside the subscriber's own block, so PCP never breaks the
#     attribution story
#
#   sub 100.64.0.10/.11 (subscribers), guest 100.64.1.10 (inside, no rule)
#      — e375i (nat inside, 100.64.0.1/22) teraplane e375w (nat outside) — wan 203.0.113.2
source "$(dirname "$0")/../lib/common.sh"
T=e375
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
PCPC="$BIN/pcpc"
( cd "$REPO" && go build -o "$PCPC" ./test/pcp/pcpc ) || { echo "FATAL: pcpc build failed"; exit 2; }

# pcpfrom <ns> <args...>: the client from a namespace (its default source
# address is the request's Client IP unless -client overrides it).
pcpfrom() { local ns="$1"; shift; OUT=$(innns "$ns" "$PCPC" -timeout 2s "$@" 2>&1); RC=$?; }
pcp() { pcpfrom $T-sub -server 100.64.0.1 "$@"; }
field() { echo "$OUT" | sed -n "s/^$1=//p" | head -1; }
stat() {
    rc "$SOCK" -json show nat pcp statistics 2>/dev/null | python3 -c "import json,sys
try:
    d = json.load(sys.stdin)
    for r in d.get('$1') or []:
        if r['name'] == '$2': print(r['count']); break
    else: print(0)
except Exception: print(-1)" 2>/dev/null || echo -1
}
leases() {
    rc "$SOCK" -json show nat pcp 2>/dev/null | python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("total", -1))
except Exception: print(-1)' 2>/dev/null || echo -1
}
extfor() { # external for the udp session from inside $1:$2
    rc "$SOCK" -json show nat sessions -inside "$1" -proto udp 2>/dev/null | python3 -c "import json,sys
try:
    for s in json.load(sys.stdin).get('sessions') or []:
        if s.get('inside','').endswith(':$2'): print(s.get('external','')); break
except Exception: pass" 2>/dev/null
}
fwd() { # subscriber -> "addr low high"
    rc "$SOCK" -json show nat forward "$1" 2>/dev/null | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    if d.get("found"): print(d.get("external",""), d.get("portLow",0), d.get("portHigh",0))
except Exception: pass' 2>/dev/null
}
restart() { # <conf>: stop the daemon and start it on a new config
    kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"
    start_teraplane "$1" "$SOCK" "$STATE" || { fail "teraplane restart"; finish; exit 1; }
    innns $T-sub ping -c1 -W1 100.64.0.1 >/dev/null 2>&1
}

section "Topology"
nsadd $T-sub; nsadd $T-wan
vlink ${T}i $T-sub eth0
innns $T-sub ip addr add 100.64.0.10/22 dev eth0
innns $T-sub ip addr add 100.64.0.11/22 dev eth0
innns $T-sub ip addr add 100.64.1.10/22 dev eth0
innns $T-sub ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

conf() { # <cgnat extras> <pcp extras> [nat extras]
cat <<CONF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/22;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
acl {
    filter pcp-policy {
        default-action permit;
        term no-mail { protocol tcp; destination-port [ 25 465 587 ]; action deny; }
    }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs {
        from 100.64.0.0/24;
        pool public;
        $1
    }
    pcp {
        lifetime { minimum 120; maximum 600; }
        rate-limit 4;
        $2
    }
    ${3:-}
    timeouts { udp 60; }
}
routing { table main { } }
CONF
}
conf "max-ports-per-subscriber 3;" "max-mappings-per-subscriber 2; filter pcp-policy;" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-sub ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "a request from the internet side is dropped, not answered"
pcpfrom $T-wan -server 203.0.113.1 -op announce
[ "$RC" = 2 ] && pass "ANNOUNCE from the WAN got no reply" || fail "the WAN was answered: rc=$RC $OUT"
[ "$(stat drops not-inside)" -ge 1 ] && pass "counted as not-inside" || fail "not-inside=$(stat drops not-inside)"

section "the Client IP field must be the packet's source"
pcp -op map -proto udp -iport 5000 -client 100.64.0.11
[ "$RC" = 0 ] && [ "$(field result)" = ADDRESS_MISMATCH ] && pass "a spoofed Client IP is ADDRESS_MISMATCH" || fail "rc=$RC $(field result)"
[ "$(stat refusals address-mismatch)" -ge 1 ] && pass "counted" || fail "address-mismatch=$(stat refusals address-mismatch)"

section "an inside host that is not a subscriber is dropped"
# The guest's source address must be the guest: route the request from it.
OUT=$(innns $T-sub bash -c "ip route replace 100.64.0.1 dev eth0 src 100.64.1.10 && '$PCPC' -server 100.64.0.1 -timeout 2s -op map -proto udp -iport 5000; r=\$?; ip route replace 100.64.0.1 dev eth0 src 100.64.0.10; exit \$r" 2>&1); RC=$?
[ "$RC" = 2 ] && pass "the guest (100.64.1.10, no cgnat rule) got no reply" || fail "the guest was answered: rc=$RC $OUT"
[ "$(stat drops not-subscriber)" -ge 1 ] && pass "counted as not-subscriber" || fail "not-subscriber=$(stat drops not-subscriber)"

section "the filter decides what may be requested"
pcp -op map -proto tcp -iport 25
[ "$RC" = 0 ] && [ "$(field result)" = NOT_AUTHORIZED ] && pass "tcp/25 is NOT_AUTHORIZED by the pcp-policy filter" || fail "tcp/25: rc=$RC $(field result)"
[ "$(field lifetime)" = 1800 ] && pass "refused with the RFC long error lifetime (1800)" || fail "lifetime $(field lifetime)"
[ "$(stat refusals filter-denied)" -ge 1 ] && pass "counted as filter-denied" || fail "filter-denied=$(stat refusals filter-denied)"
pcp -op map -proto tcp -iport 8080 -eport 40000
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "tcp/8080 is granted" || fail "tcp/8080: rc=$RC $(field result)"
EXT1=$(field ext); N1=$(field nonce)

section "THIRD_PARTY is refused until configured"
pcp -op map -proto udp -iport 5000 -third-party 100.64.0.11
[ "$RC" = 0 ] && [ "$(field result)" = UNSUPP_OPTION ] && pass "THIRD_PARTY is UNSUPP_OPTION by default" || fail "rc=$RC $(field result)"
[ "$(stat refusals third-party-refused)" -ge 1 ] && pass "counted" || fail "third-party-refused=$(stat refusals third-party-refused)"

section "max-mappings-per-subscriber (2) refuses the third"
pcp -op map -proto udp -iport 5001
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "second mapping granted" || fail "rc=$RC $(field result)"
pcp -op map -proto udp -iport 5002
[ "$RC" = 0 ] && [ "$(field result)" = USER_EX_QUOTA ] && pass "third mapping is USER_EX_QUOTA" || fail "rc=$RC $(field result)"
[ "$(leases)" = 2 ] && pass "two leases held" || fail "$(leases) leases"

section "commit: third-party on, mapping quota raised; the port quota (3) takes over"
conf "max-ports-per-subscriber 3;" "max-mappings-per-subscriber 8; third-party; filter pcp-policy;" >"$RUNDIR/teraplane2.conf"
rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment "pcp third-party" >/dev/null 2>&1
sleep 0.5
[ "$(leases)" = 2 ] && pass "the leases survived the commit" || fail "$(leases) leases after the commit"
pcp -op map -proto udp -iport 5002
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "third mapping granted now (3 of 3 ports)" || fail "rc=$RC $(field result)"
pcp -op map -proto udp -iport 5003
[ "$RC" = 0 ] && [ "$(field result)" = USER_EX_QUOTA ] && pass "fourth is USER_EX_QUOTA: the cgnat port quota binds PCP too" || fail "rc=$RC $(field result)"
expect_show "show nat errors names the port limit" "$SOCK" "subscriber-port-limit" -- show nat errors

section "third-party: a subscriber may open a port for a neighbour in the same rule, and only there"
pcp -op map -proto udp -iport 6000 -third-party 100.64.0.11
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "100.64.0.10 opened udp/6000 for 100.64.0.11" || fail "rc=$RC $(field result)"
expect_show "the lease belongs to the neighbour, the client is recorded" "$SOCK" "100.64.0.11:6000.*100.64.0.10" -- show nat pcp
pcp -op map -proto udp -iport 6000 -third-party 100.64.1.10
[ "$RC" = 2 ] && pass "a third-party request for a non-subscriber is dropped" || fail "rc=$RC $(field result)"
pcp -op map -proto udp -iport 6000 -third-party 100.64.0.10
[ "$RC" = 0 ] && [ "$(field result)" = MALFORMED_REQUEST ] && pass "THIRD_PARTY naming the requester itself is MALFORMED_REQUEST (section 13.1)" || fail "rc=$RC $(field result)"
pcp -op map -proto udp -iport 6000 -third-party 100.64.0.1
[ "$RC" = 0 ] && [ "$(field result)" = NOT_AUTHORIZED ] && pass "THIRD_PARTY naming the gateway's own address is NOT_AUTHORIZED" || fail "rc=$RC $(field result)"
pcp -op map -proto udp -iport 6000 -third-party 100.64.0.0
[ "$RC" = 0 ] && [ "$(field result)" = NOT_AUTHORIZED ] && pass "THIRD_PARTY naming the subnet's network address is NOT_AUTHORIZED" || fail "rc=$RC $(field result)"
[ "$(stat refusals local-target)" -ge 2 ] && pass "counted as local-target" || fail "local-target=$(stat refusals local-target)"

section "a cgnat rule with filtering address-dependent cannot serve pcp"
# Such a rule drops the unsolicited inbound traffic a mapping exists to admit,
# so the mapping would be granted and dead. Refused at commit, not at runtime.
conf "max-ports-per-subscriber 3; filtering address-dependent;" "max-mappings-per-subscriber 8; third-party; filter pcp-policy;" >"$RUNDIR/teraplane-adf.conf"
rc "$SOCK" config load "$RUNDIR/teraplane-adf.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "adf" 2>&1); rc_=$?
[ "$rc_" != 0 ] && echo "$out" | grep -q "filtering address-dependent" && pass "the commit is refused and names the filtering mode" || fail "commit rc=$rc_: $out"
rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment "back" >/dev/null 2>&1 || true

section "PREFER_FAILURE"
# Start from a clean subscriber (it is at its port quota), give tcp 8080 port
# 40000, then ask for 40000 for another socket: that cannot be honoured. With
# PREFER_FAILURE that is a refusal, without it a different port.
rc "$SOCK" clear nat pcp -inside 100.64.0.10 >/dev/null 2>&1
pcp -op map -proto tcp -iport 8080 -eport 40000
[ "$RC" = 0 ] && [ "$(field extport)" = 40000 ] && pass "tcp/8080 holds 40000 again" || fail "rc=$RC $(field result) extport=$(field extport)"
pcp -op map -proto tcp -iport 8081 -eport 40000 -prefer-failure
[ "$RC" = 0 ] && [ "$(field result)" = CANNOT_PROVIDE_EXTERNAL ] && pass "a taken suggested port with PREFER_FAILURE is CANNOT_PROVIDE_EXTERNAL" || fail "rc=$RC $(field result)"
pcp -op map -proto tcp -iport 8081 -eport 40000
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && [ "$(field extport)" != 40000 ] && pass "without PREFER_FAILURE a different port is granted ($(field extport))" \
    || fail "rc=$RC $(field result) extport=$(field extport)"

section "rate limit: 4 requests per second per client, burst 16"
before=$(stat drops rate-limited)
pcpfrom $T-sub -server 100.64.0.1 -op announce -count 40 -timeout 100ms
after=$(stat drops rate-limited)
info "rate-limited drops: ${before} -> ${after}"
[ "${after:-0}" -ge $((before + 10)) ] && pass "a 40-request burst was mostly dropped and counted" || fail "the flood was not limited"

section "mode deterministic: the granted port is inside the subscriber's block"
conf "mode deterministic;" "" >"$RUNDIR/teraplane-det.conf"
restart "$RUNDIR/teraplane-det.conf"
set -- $(fwd 100.64.0.10); a=$1; lo=$2; hi=$3
[ -n "$a" ] && pass "100.64.0.10 owns $a ports $lo-$hi" || fail "show nat forward gave no answer"
pcp -op map -proto udp -iport 5000 -eport 40000
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "MAP granted under deterministic mode" || fail "rc=$RC $(field result)"
p=$(field extport)
if [ -n "$a" ] && [ "$(field ext)" = "$a:$p" ] && [ "$p" -ge "$lo" ] && [ "$p" -le "$hi" ]; then
    pass "the port ($p) is inside the subscriber's own block, on its address"
else
    fail "granted $(field ext), block is $a:$lo-$hi"
fi
expect_show "show nat reverse attributes the PCP port to the subscriber" "$SOCK" "100.64.0.10" -- show nat reverse "$a:$p"

section "dynamic port blocks: the granted port shares the subscriber's block"
conf "port-block-size 1024;" "" >"$RUNDIR/teraplane-blk.conf"
restart "$RUNDIR/teraplane-blk.conf"
innns $T-sub bash -c "echo hi | timeout 2 nc -u -w1 -p 7000 -s 100.64.0.10 203.0.113.2 9999" >/dev/null 2>&1 || true
sleep 0.3
e=$(extfor 100.64.0.10 7000); info "traffic from :7000 uses ${e:-none}"
pcp -op map -proto udp -iport 5000 -eport 40000
[ "$RC" = 0 ] && [ "$(field result)" = SUCCESS ] && pass "MAP granted under port blocks" || fail "rc=$RC $(field result)"
p=$(field extport); ip=$(field ext); ip=${ip%%:*}
if [ -n "$e" ] && [ "${e%%:*}" = "$ip" ] && [ $(( ${e##*:} / 1024 )) = $(( p / 1024 )) ]; then
    pass "the PCP port ($p) is in the same 1024-port block as the traffic (${e##*:})"
else
    fail "PCP granted $ip:$p, traffic uses ${e:-none}"
fi

section "sanity"
expect_show "the NAT store is consistent" "$SOCK" "^ok" -- show nat consistency
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
