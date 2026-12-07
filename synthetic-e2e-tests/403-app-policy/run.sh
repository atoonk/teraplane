#!/usr/bin/env bash
# 403 — application-aware firewall policy (docs/DESIGN-DPI.md M4).
# `application` as an ordinary ACL match primitive, enforced on the wire with
# real nDPI: a BitTorrent blocklist, an application+port-list allow term, a
# hard L4 block above the app terms, and the pre-identification leak measured
# and REPORTED rather than hidden.
#
# Requires a binary built with a classifier: make build NDPI=static
#
#   lan 10.0.50.10 ─ e403a (ingress-acl lan-out) teraplane e403b (ingress-acl wan-in) ─ wan 10.0.51.10
source "$(dirname "$0")/../lib/common.sh"
T=e403
SOCK="$RUNDIR/$T.sock"

if ! grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null; then
    echo "SKIP: teraplane was built without a classifier (make build NDPI=static)"
    exit $E2E_SKIP
fi

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.50.10/24 dev eth0
innns $T-a ip route add default via 10.0.50.1
innns $T-b ip addr add 10.0.51.10/24 dev eth0
innns $T-b ip route add default via 10.0.51.1

cat >"$RUNDIR/protos.txt" <<'EOP'
host:"work.test"@WorkSite
EOP

# Blocklist posture: default permit, deny the named application. The leak a
# deny rule cannot avoid (identification needs the packets it would deny) is
# what the app-denied counters measure.
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; }
    dpi { enable; packet-budget 8; classify-timeout 2; protocols-file $RUNDIR/protos.txt; }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.50.1/24; ingress-acl lan-out; }
    ${T}b { driver afpacket; address 10.0.51.1/24; ingress-acl wan-in; }
}
acl {
    filter lan-out {
        term hard-block     { protocol tcp; destination-port 4444; count hard; action deny; }
        term block-torrent  { application bittorrent; count torrent; action deny; }
        term work-web       { protocol tcp; destination-port [ 8443 9443 ]; application worksite; count work; action permit; }
        default-action permit;
    }
    filter wan-in {
        term returns { state established; action permit; }
        default-action deny;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-a "" 10.0.51.10 >/dev/null 2>&1
rc "$SOCK" clear flows -all >/dev/null 2>&1

# settled_hits waits for a term's counter to hold still across two reads, then
# prints it. Sampling right after a client exits races that client's own
# trailing FIN/ACKs — the counter is eventually-consistent with the wire, and
# an assertion that "nothing more matched" needs the wire to have gone quiet.
settled_hits() {
    local term="$1" a b
    a=$(acl_hits "$SOCK" "$term")
    for i in $(seq 1 20); do
        sleep 0.4
        b=$(acl_hits "$SOCK" "$term")
        [ "$a" = "$b" ] && break
        a="$b"
    done
    echo "$a"
}

dpifield() { rc "$SOCK" -json show dpi 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('$1',''))
except Exception: print('')
" 2>/dev/null; }

section "the policy compiled: unknown application names would have failed the commit"
expect_show "show acl renders the application match" "$SOCK" "app bittorrent" -- show acl
expect_show "show acl renders the port list" "$SOCK" "dport 8443,9443" -- show acl
# Set the action first: the config layer validates term SHAPE on every set,
# and an action-less term is refused before the application name is even
# considered. Name resolution is the commit's job (the running classifier's
# catalog), and that is the refusal under test.
rc "$SOCK" set acl filter lan-out term bogus action permit >/dev/null 2>&1
rc "$SOCK" set acl filter lan-out term bogus application no-such-app-xyz >/dev/null 2>&1
# Capture, then grep: piping `rc commit` into grep under pipefail makes the
# pipeline fail on the commit's own (expected!) non-zero exit even when grep
# matches — the refusal under test would flunk its own assertion.
out=$(rc "$SOCK" commit 2>&1)
if printf '%s' "$out" | grep -q "unknown application"; then
    pass "a commit naming an unknown application is refused with the reason"
else
    fail "an unknown application name was accepted (commit said: $out)"
fi
rc "$SOCK" discard >/dev/null 2>&1
expect_show "the refused commit left the old policy running" "$SOCK" "app bittorrent" -- show acl

section "a deny ABOVE the app terms blocks packet one, no flow, no classification"
b=$(acl_hits "$SOCK" hard-block)
expect_tcp_refused "lan -> wan:4444 refused immediately" $T-a 10.0.51.10 4444
expect_acl_hit "the SYN hit hard-block" "$SOCK" hard-block "$b"

section "BitTorrent is identified and then denied; the leak is measured"
# A deterministic BitTorrent handshake: 0x13 + "BitTorrent protocol" + 8
# reserved + 20-byte info-hash + 20-byte peer-id. Real TCP, real bytes nDPI's
# dissector names without any external database.
innns $T-b bash -c 'timeout 8 nc -l -p 6881 >/dev/null 2>&1 &'
innns $T-a python3 - <<'EOPY' >/dev/null 2>&1
import socket, time
s = socket.create_connection(("10.0.51.10", 6881), timeout=3)
hs = b"\x13BitTorrent protocol" + b"\x00"*8 + b"H"*20 + b"P"*20
s.sendall(hs)
time.sleep(0.5)
try:
    for i in range(10):
        s.sendall(b"piece-data-" * 10)
        time.sleep(0.1)
except OSError:
    pass  # the firewall cut us off: expected
s.close()
EOPY
b=$(acl_hits "$SOCK" block-torrent)
if [ -n "$b" ] && [ "$b" -gt 0 ] 2>/dev/null; then
    pass "block-torrent matched classified BitTorrent ($b packets denied)"
else
    fail "block-torrent never matched (hits=$b)"
fi
denied=$(dpifield appDeniedFlows)
leakp=$(dpifield leakedPackets)
leakb=$(dpifield leakedBytes)
if [ -n "$denied" ] && [ "$denied" -ge 1 ] 2>/dev/null; then
    pass "the flow is counted as application-denied"
else
    fail "appDeniedFlows=$denied"
fi
if [ -n "$leakp" ] && [ "$leakp" -ge 1 ] 2>/dev/null && [ "$leakp" -le 16 ] 2>/dev/null; then
    # THE number this milestone promises to publish: what escaped before the
    # deny could exist. Budget is 8 packets, so the leak must sit under it
    # plus the TCP handshake.
    pass "pre-identification leak: $leakp packets, $leakb bytes (budget 8)"
else
    fail "leaked packets '$leakp' outside the credible range 1..16"
fi
expect_show "show dpi reports the leak" "$SOCK" "app-denied: .*escaped before identification" -- show dpi

section "application + port list on one term"
innns $T-b bash -c 'timeout 6 nc -l -p 8443 >/dev/null 2>&1 &'
innns $T-a bash -c 'timeout 3 openssl s_client -connect 10.0.51.10:8443 -servername portal.work.test </dev/null' >/dev/null 2>&1
b=$(acl_hits "$SOCK" work-web)
if [ -n "$b" ] && [ "$b" -gt 0 ] 2>/dev/null; then
    pass "WorkSite on a listed port matched work-web"
else
    fail "work-web hits=$b"
fi
innns $T-b bash -c 'timeout 6 nc -l -p 9443 >/dev/null 2>&1 &'
innns $T-a bash -c 'timeout 3 openssl s_client -connect 10.0.51.10:9443 -servername portal.work.test </dev/null' >/dev/null 2>&1
b2=$(settled_hits work-web)
if [ "$b2" -gt "$b" ] 2>/dev/null; then
    pass "the second listed port (9443) matches the same term"
else
    fail "9443 did not match the port list ($b -> $b2)"
fi
# Right port, wrong application: must NOT hit work-web (falls to default).
innns $T-b bash -c 'timeout 6 nc -l -p 8443 >/dev/null 2>&1 &'
innns $T-a bash -c 'timeout 3 openssl s_client -connect 10.0.51.10:8443 -servername other.example </dev/null' >/dev/null 2>&1
b3=$(settled_hits work-web)
if [ "$b3" = "$b2" ]; then
    pass "a different application on 8443 does not match the app term"
else
    fail "wrong app matched work-web ($b2 -> $b3)"
fi

section "unknown traffic under the blocklist posture keeps flowing"
http_server $T-b 10.0.51.10 9000
expect_http "unclassified-then-HTTP traffic passes (default permit)" $T-a "http://10.0.51.10:9000/"

section "a policy commit affects a classified flow on its next packet"
before=$(acl_hits "$SOCK" torrent 2>/dev/null || echo 0)
rc "$SOCK" delete acl filter lan-out term block-torrent >/dev/null 2>&1
if rc "$SOCK" commit >/dev/null 2>&1; then pass "commit removing block-torrent succeeded"; else fail "commit failed"; fi
innns $T-b bash -c 'timeout 6 nc -l -p 6882 >/dev/null 2>&1 &'
innns $T-a python3 - <<'EOPY' >/dev/null 2>&1
import socket, time
s = socket.create_connection(("10.0.51.10", 6882), timeout=3)
s.sendall(b"\x13BitTorrent protocol" + b"\x00"*8 + b"H"*20 + b"Q"*20)
time.sleep(0.5)
ok = True
try:
    for i in range(5):
        s.sendall(b"still-flowing" * 8)
        time.sleep(0.1)
except OSError:
    ok = False
open("/tmp/e403-bt2", "w").write("ok" if ok else "cut")
s.close()
EOPY
if innns $T-a cat /tmp/e403-bt2 2>/dev/null | grep -q ok; then
    pass "BitTorrent flows after the deny term was removed"
else
    fail "traffic still denied after the term was removed"
fi
denied2=$(dpifield appDeniedFlows)
if [ "$denied2" = "$denied" ]; then
    pass "no new application-denied flows after the commit"
else
    fail "appDeniedFlows moved after the term was removed ($denied -> $denied2)"
fi

section "lifecycle stays clean under enforcement"
rc "$SOCK" clear flows -all >/dev/null 2>&1
drain() { [ "$(dpifield inFlight)" = "0" ]; }
expect_eventually "classifier state drains after clear" 20 drain
if [ "$(dpifield atCapacity)" = "0" ]; then pass "no capacity refusals"; else fail "atCapacity=$(dpifield atCapacity)"; fi

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then
    fail "panics nonzero"
else
    pass "panics counter is zero"
fi
finish
