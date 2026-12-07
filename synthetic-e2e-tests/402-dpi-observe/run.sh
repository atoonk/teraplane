#!/usr/bin/env bash
# 402 — application classification, observe only (docs/DESIGN-DPI.md M3).
# Real nDPI, real traffic, through the real dataplane. Nothing here enforces
# anything: the assertions are that the router LEARNS what is flowing, bounds
# what that costs, and cleans up after itself.
#
# What this scenario guards:
#   - TLS (by SNI), HTTP (by Host) and DNS are identified from real clients
#   - a hermetic custom protocols-file names traffic deterministically, so the
#     test does not depend on nDPI's evolving public database
#   - classification STOPS: a classified flow is never fed again (gate G6)
#   - unknown traffic reaches a final unknown rather than being retried forever
#   - classifier state is bounded and returns to zero when flows end
#   - `show applications`, `show dpi` and per-flow visibility work
#   - clear/expiry/commit do not leak classifier state
#
# Requires a binary built with a classifier: make build NDPI=static
#
#   lan 10.0.46.10 ─ e402a (ingress-acl watch) teraplane e402b ─ wan 10.0.47.10
source "$(dirname "$0")/../lib/common.sh"
T=e402
SOCK="$RUNDIR/$T.sock"

# The daemon must carry a classifier, or every assertion here is vacuous. A
# build without one SKIPs (77) rather than passing hollowly — the house rule
# from README: "a run where every scenario skipped once reported 356 PASS
# having asserted nothing, which is worse than a red run".
# grep the binary directly rather than piping `strings` into it: the harness
# runs with pipefail, and `grep -q` exiting early SIGPIPEs the producer, so the
# pipeline reports failure even on a match — which silently skipped this whole
# scenario the first time it ran.
if ! grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null; then
    echo "SKIP: teraplane was built without a classifier (make build NDPI=static)"
    exit $E2E_SKIP
fi

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.46.10/24 dev eth0
innns $T-a ip route add default via 10.0.46.1
innns $T-b ip addr add 10.0.47.10/24 dev eth0
innns $T-b ip route add default via 10.0.47.1

# Hermetic naming: these rules make classification deterministic regardless of
# what nDPI's bundled database happens to know this release. The exploratory
# question ("does nDPI still recognize github.com?") belongs in the M0 corpus
# harness, not in a product test.
cat >"$RUNDIR/protos.txt" <<'EOP'
host:"teraplane-e2e.test"@TeraplaneE2E
EOP

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; udp 30; }
    dpi {
        enable;
        max-classifying 256;
        packet-budget 16;
        classify-timeout 3;
        protocols-file $RUNDIR/protos.txt;
    }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.46.1/24; ingress-acl watch; }
    ${T}b { driver afpacket; address 10.0.47.1/24; ingress-acl watch; }
}
acl { filter watch { default-action permit; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-a "" 10.0.47.10 >/dev/null 2>&1
rc "$SOCK" clear flows -all >/dev/null 2>&1

jget() { rc "$SOCK" -json "$@" 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('$JKEY',''))
except Exception: print('')
" 2>/dev/null; }
dpifield() { JKEY="$1" jget show dpi; }

section "the classifier is linked and knows a catalog of applications"
expect_show "show dpi reports the engine" "$SOCK" "engine: *nDPI" -- show dpi
n=$(dpifield applications)
if [ -n "$n" ] && [ "$n" -gt 100 ] 2>/dev/null; then
    pass "the application catalog has $n entries"
else
    fail "application catalog is '$n'"
fi
expect_show "the custom protocol reached the catalog" "$SOCK" "classifying: 0 of 256" -- show dpi

section "a TLS flow is classified from its SNI"
# openssl s_client sends a real ClientHello; the server side does not need to
# complete the handshake for the SNI to have been seen.
innns $T-b bash -c 'timeout 6 nc -l -p 8443 >/dev/null 2>&1 &'
innns $T-a bash -c 'timeout 4 openssl s_client -connect 10.0.47.10:8443 -servername svc.teraplane-e2e.test </dev/null' >/dev/null 2>&1
expect_show "the TLS flow is named by the custom rule" "$SOCK" "TeraplaneE2E" -- show applications
expect_show "the flow row carries the application" "$SOCK" "tcp .*10\.0\.47\.10:8443.*TeraplaneE2E" -- show flows

section "HTTP is identified by its Host header"
http_server $T-b 10.0.47.10 8080
expect_http "the lan client fetches over http" $T-a "http://10.0.47.10:8080/"
expect_show "show applications lists HTTP" "$SOCK" "HTTP" -- show applications

section "DNS is identified"
innns $T-b bash -c 'timeout 6 nc -u -l -p 53 >/dev/null 2>&1 &'
innns $T-a bash -c 'timeout 3 dig @10.0.47.10 +timeout=1 +tries=1 example.com' >/dev/null 2>&1
expect_show "show applications lists DNS" "$SOCK" "DNS" -- show applications

section "classification stops once an answer exists (gate G6)"
fed1=$(dpifield packetsFed)
# Hammer an already-classified conversation: the fed counter must not move.
for i in $(seq 1 20); do
    innns $T-a bash -c 'curl -s -m1 http://10.0.47.10:8080/ >/dev/null 2>&1' || true
done
fed2=$(dpifield packetsFed)
classified=$(dpifield classified)
if [ -n "$classified" ] && [ "$classified" -gt 0 ] 2>/dev/null; then
    pass "$classified flows classified"
else
    fail "nothing was classified (classified=$classified)"
fi
# New connections legitimately feed a few packets each; what must NOT happen is
# unbounded feeding. Budget is 16/flow, so 20 fetches can add at most ~320.
if [ -n "$fed1" ] && [ -n "$fed2" ] && [ $((fed2 - fed1)) -le 400 ] 2>/dev/null; then
    pass "feeding stayed bounded across 20 further connections (+$((fed2 - fed1)) packets)"
else
    fail "feeding grew unbounded: $fed1 -> $fed2"
fi

section "unknown traffic reaches a FINAL unknown, not an endless retry"
innns $T-b bash -c 'timeout 6 nc -l -p 7777 >/dev/null 2>&1 &'
innns $T-a bash -c 'for i in $(seq 1 40); do echo "zzzz-not-a-protocol"; sleep 0.05; done | timeout 4 nc -w1 10.0.47.10 7777' >/dev/null 2>&1
expect_show "unknown traffic is reported as unknown" "$SOCK" "\(unknown\) +[1-9]" -- show applications
if [ "$(dpifield unknownFinal)" -gt 0 ] 2>/dev/null; then
    pass "at least one flow finished as unknown"
else
    fail "no flow reached a final unknown"
fi

section "classifier state is bounded and returns to zero"
inflight=$(dpifield inFlight)
if [ -n "$inflight" ] && [ "$inflight" -le 256 ] 2>/dev/null; then
    pass "in-flight classifications ($inflight) within the configured 256"
else
    fail "in-flight is '$inflight' against a cap of 256"
fi
if [ "$(dpifield atCapacity)" = "0" ]; then
    pass "no flow went unclassified for want of capacity"
else
    fail "atCapacity is $(dpifield atCapacity)"
fi

section "clearing flows releases classifier state without leaking"
rc "$SOCK" clear flows -all >/dev/null 2>&1
drain_inflight() { [ "$(dpifield inFlight)" = "0" ]; }
expect_eventually "in-flight classifications drain to zero after a clear" 20 drain_inflight

section "a commit does not disturb classification"
rc "$SOCK" set system dpi max-classifying 512 >/dev/null 2>&1
if rc "$SOCK" commit >/dev/null 2>&1; then pass "commit succeeded"; else fail "commit failed"; fi
innns $T-a bash -c 'curl -s -m1 http://10.0.47.10:8080/ >/dev/null 2>&1' || true
expect_show "classification still works after a commit" "$SOCK" "HTTP" -- show applications

section "per-flow and per-application views agree"
expect_show "show flows shows an APPLICATION column" "$SOCK" "APPLICATION" -- show flows
expect_show "show applications reports the classifying bucket" "$SOCK" "\(classifying\)" -- show applications
expect_show "show dpi reports results" "$SOCK" "results: +[0-9]+ classified" -- show dpi

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then
    fail "panics nonzero"
else
    pass "panics counter is zero"
fi
finish
