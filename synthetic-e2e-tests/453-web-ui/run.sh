#!/usr/bin/env bash
# 453 — the built-in status page: `system { web { ... } }` serves the page,
# the read-only JSON behind it, rates, the event stream and /metrics, to the
# allow-list and nobody else, and it is moved live.
#
# What this scenario guards:
#   - `/` is the page, `/static/*` its two files and nothing else, and the
#     JSON under /api/v1 is the same the unix socket serves (interfaces here
#     are `teractl -json show interfaces` there)
#   - /api/v1/rates carries a non-zero rate under a ping flood: the daemon
#     samples once a second, so a page shows numbers from its first poll
#   - /api/v1/config is the running configuration with its secrets redacted:
#     the file's WireGuard private key is not on the page, in text or JSON
#   - the listener writes nothing: POST is 405, the candidate/commit paths
#     of the unix socket are not routed
#   - the event stream carries the sampler's bgp-neighbor transitions when a
#     bird peer is disabled and re-enabled, and every commit
#   - `set system web port` moves the listener live (no port restart, the
#     old port stops answering); `set system web listen` + `allow` moves it
#     to a LAN address where the allow-list decides on the TCP peer: an
#     allowed source is served, another address on the same host is 403,
#     and X-Forwarded-For / X-Real-IP / Forwarded from that address do not
#     turn it into the allowed one
#   - off loopback, a web block with no allow-list is refused at boot
#
# Topology (root namespace holds teraplane and the kernel side of the page):
#
#   e453-r (bird, 10.0.0.10) ─ e453i teraplane
#   e453-c (10.0.99.10 + .11)  ─ e453w: a kernel address 10.0.99.1 for the page,
#                                        NOT a teraplane port
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-240}"
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e453
SOCK="$RUNDIR/$T.sock"
P1=$((18080 + RANDOM % 200))
P2=$((18300 + RANDOM % 200))
P3=$((18500 + RANDOM % 200))

section "Topology: a BGP peer, a page client with two addresses, the router"
nsadd $T-r; nsadd $T-c
vlink ${T}i $T-r eth0
vlink ${T}w $T-c eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-c ip addr add 10.0.99.10/24 dev eth0
innns $T-c ip addr add 10.0.99.11/24 dev eth0
ip addr add 10.0.99.1/24 dev ${T}w   # the page's LAN address lives in the kernel

if command -v wg >/dev/null 2>&1; then
    WG_PRIV=$(wg genkey); PEER_PUB=$(wg genkey | wg pubkey)
else
    WG_PRIV=$(head -c 32 /dev/urandom | base64); PEER_PUB=$(head -c 32 /dev/urandom | base64)
fi

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    web { listen 127.0.0.1; port $P1; }
}
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $WG_PRIV;
            listen-port 51820;
            listen-address 10.0.0.1;
            peer far { public-key $PEER_PUB; endpoint 10.0.0.10:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing {
    table main { }
    bgp { local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; } }
}
EOF
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter { if net = 192.0.2.0/24 then accept; reject; }; };
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp_established() { api "$SOCK" http://localhost/v1/state/bgp 2>/dev/null | grep -q '"sessionState":"ESTABLISHED"'; }
expect_eventually "the bird session is ESTABLISHED" 90 bgp_established

# web <curl args...>: the page over TCP, from the root namespace.
web() { curl -s --max-time 5 "$@"; }
# code <url> [curl args...]: the HTTP status only.
code() { local u="$1"; shift; curl -s -o /dev/null --max-time 5 -w '%{http_code}' "$@" "$u"; }
# result <url>: the API envelope's result, as JSON on stdout.
result() { web "$1" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["result"]))'; }
# stream <base> : two seconds of the event stream's data lines. Read into a
# variable, never piped into grep -q: under pipefail the pipeline is curl's
# 28 (the stream never ends) whatever grep found.
stream() { local out; out=$(curl -s -N --max-time 2 "$1/api/v1/events" 2>/dev/null); grep '^data:' <<<"$out"; }
stream_has() { local out; out=$(stream "$1"); grep -q "$2" <<<"$out"; }
live_commit() { # <desc>: the candidate commits without a port restart
    local out; out=$(api "$SOCK" -X POST http://localhost/v1/config/commit)
    if echo "$out" | grep -q '"generation"' && ! echo "$out" | grep -q '"portRestart":true'; then
        pass "$1 commits live (no port restart)"
    else fail "$1 did not commit live: $out"; fi
}
B="http://127.0.0.1:$P1"

section "the page and its files"
[ "$(code $B/)" = 200 ] && pass "GET / is 200" || fail "GET / is $(code $B/)"
web $B/ | grep -q '<title>Teraplane</title>' && pass "/ is the status page" || fail "/ is not the page"
web -D - -o /dev/null $B/ | grep -qi '^content-security-policy: default-src' && pass "the page carries a CSP" || fail "no CSP on the page"
web -D - -o /dev/null $B/ | grep -qi '^cache-control: no-store' && pass "the page is never cached" || fail "no Cache-Control: no-store"
web -D - -o /dev/null $B/static/app.js | grep -qi '^content-type: text/javascript' && pass "/static/app.js is served as JavaScript" || fail "app.js content type"
[ "$(code $B/static/style.css)" = 200 ] && pass "/static/style.css is served" || fail "style.css missing"
[ "$(code $B/static/index.html)" = 404 ] && pass "a file not on the static list is 404" || fail "an unlisted static path was served"
[ "$(code $B/static/../../etc/passwd)" != 200 ] && pass "a path outside the static list is not served" || fail "a traversal path was served"
rc "$SOCK" show web | grep -q "http://127.0.0.1:$P1/" && pass "show web names the listener" || fail "show web does not name the listener: $(rc "$SOCK" show web)"

section "the JSON under /api/v1 is the socket's read-only state"
[ "$(code $B/api/v1/status)" = 200 ] && pass "/api/v1/status is served" || fail "/api/v1/status is $(code $B/api/v1/status)"
web $B/api/v1/status | grep -q "\"hostname\":\"$T\"" && pass "/api/v1/status is this router" || fail "status does not carry the hostname"
A=$(result $B/api/v1/state/interfaces | python3 -c 'import json,sys; print(",".join(sorted(i["name"] for i in json.load(sys.stdin))))')
S=$(rc "$SOCK" -json show interfaces | python3 -c 'import json,sys; print(",".join(sorted(i["name"] for i in json.load(sys.stdin))))')
[ -n "$A" ] && [ "$A" = "$S" ] && pass "/api/v1/state/interfaces lists what the socket lists ($A)" || fail "interfaces differ: page=$A socket=$S"
web $B/api/v1/state/bgp | grep -q '"sessionState":"ESTABLISHED"' && pass "/api/v1/state/bgp shows the established neighbor" || fail "bgp state not on the page"
[ "$(code $B/api/v1/state/web)" = 200 ] && pass "/api/v1/state/web (the listener's own state) is served" || fail "/api/v1/state/web missing"
web $B/metrics | grep -q '^teraplane_build_info' && pass "/metrics is served on the page's listener" || fail "/metrics not served"

section "rates: the daemon's one-second sampler"
innns $T-r ping -q -f -c 3000 -w 8 10.0.0.1 >/dev/null 2>&1 &
PINGPID=$!; _PIDS+=($PINGPID)
rate_seen() { result "$B/api/v1/rates?window=10m&interface=${T}i" | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=r.get("interfaces",{}).get(sys.argv[1],[])
sys.exit(0 if r.get("sampled") and any(x["rxPps"]>100 and x["rxBps"]>0 for x in s) else 1)' ${T}i; }
expect_eventually "/api/v1/rates shows the ping flood on ${T}i (>100 pps, sampled by the daemon)" 10 rate_seen
wait $PINGPID 2>/dev/null
web "$B/api/v1/rates?window=25h" | grep -q 'between 1s and 24h' && pass "a window over 24h is refused" || fail "window=25h accepted"
rc "$SOCK" show rates ${T}i | grep -q "${T}i" && pass "show rates prints the same series on the socket" || fail "show rates: $(rc "$SOCK" show rates ${T}i 2>&1 | head -2)"

section "the running configuration is on the page with its secrets redacted"
CT=$(web $B/api/v1/config)
echo "$CT" | grep -q 'wg0' && pass "/api/v1/config carries the configuration (wg0 is in it)" || fail "config text lacks wg0"
echo "$CT" | grep -q "$WG_PRIV" && fail "the WireGuard private key is on the page" || pass "the WireGuard private key is not on the page"
echo "$CT" | grep -q 'redacted' && pass "the key reads as <redacted>, not as absent" || fail "no redaction marker"
CJ=$(web "$B/api/v1/config?format=json")
echo "$CJ" | grep -q "$WG_PRIV" && fail "the private key is in the JSON form" || pass "the JSON form is redacted too"
grep -q "$WG_PRIV" "$RUNDIR/teraplane.conf" && pass "(the file itself does hold the key)" || fail "test setup: key not in file"
rc "$SOCK" show config | grep -q "$WG_PRIV" && pass "show config on the unix socket still prints it (that is the operator's socket)" || fail "show config lost the key"

section "the listener writes nothing"
[ "$(code $B/api/v1/status -X POST)" = 405 ] && pass "POST is 405" || fail "POST /api/v1/status is $(code $B/api/v1/status -X POST)"
[ "$(code $B/api/v1/config -X PUT -d x)" = 405 ] && pass "PUT /api/v1/config is 405" || fail "PUT config is $(code $B/api/v1/config -X PUT -d x)"
[ "$(code $B/api/v1/config/candidate)" = 404 ] && pass "the candidate is not routed" || fail "candidate served: $(code $B/api/v1/config/candidate)"
[ "$(code $B/api/v1/config/commit -X POST)" != 200 ] && pass "commit is not routed" || fail "commit answered 200"
[ "$(code $B/v1/config/active)" = 404 ] && pass "the socket's /v1 paths are not routed" || fail "/v1/config/active served"
[ "$(code $B/api/v1/trace -X POST -d '{"count":1}')" != 200 ] && pass "trace is not routed" || fail "trace armed from the page"

section "the event stream: commits and bgp-neighbor transitions"
BIRDC disable teraplane >/dev/null
down_event() { stream_has $B '"type":"bgp-neighbor".*"address":"10.0.0.10".*"from":"ESTABLISHED"'; }
expect_eventually "a bgp-neighbor event says the session left ESTABLISHED" 20 down_event
BIRDC enable teraplane >/dev/null
up_event() { stream_has $B '"type":"bgp-neighbor".*"address":"10.0.0.10".*"to":"ESTABLISHED"'; }
expect_eventually "a bgp-neighbor event says it is back" 45 up_event
OUT=$(timeout 3 "$TERACTL" -socket "$SOCK" events 2>/dev/null)
grep -q 'bgp-neighbor' <<<"$OUT" && pass "teractl events shows the same transitions" || fail "bgp-neighbor missing from teractl events"

section "set system web port moves the listener live"
expect_ok "set port $P2" rc "$SOCK" set system web port $P2
live_commit "port change"
B2="http://127.0.0.1:$P2"
new_port_up() { [ "$(code $B2/api/v1/status)" = 200 ]; }
expect_eventually "the page answers on :$P2" 10 new_port_up
[ "$(code $B/)" = 000 ] && pass "the old port stopped answering" || fail "the old port still answers: $(code $B/)"
rc "$SOCK" show web | grep -q ":$P2/" && pass "show web reports the new port" || fail "show web: $(rc "$SOCK" show web | head -1)"
stream_has $B2 '"kind":"web"' && pass "the commit that moved it is in the stream (kind web)" || fail "no web commit event"

section "listen on a LAN address: the allow-list judges the TCP peer"
expect_ok "set listen 10.0.99.1" rc "$SOCK" set system web listen 10.0.99.1
expect_ok "set allow 10.0.99.10/32" rc "$SOCK" set system web allow 10.0.99.10/32
live_commit "listen + allow"
L="http://10.0.99.1:$P2"
ccode() { local u="$1" src="$2"; shift 2; innns $T-c curl -s -o /dev/null --max-time 5 --interface "$src" -w '%{http_code}' "$@" "$u"; }
allowed_up() { [ "$(ccode $L/api/v1/status 10.0.99.10)" = 200 ]; }
expect_eventually "10.0.99.10 (in allow) is served" 10 allowed_up
[ "$(ccode $L/api/v1/status 10.0.99.11)" = 403 ] && pass "10.0.99.11 (not in allow) is 403" || fail "10.0.99.11 got $(ccode $L/api/v1/status 10.0.99.11)"
innns $T-c curl -s --max-time 5 --interface 10.0.99.11 $L/ | grep -q 'not in the web listener' && pass "the 403 says why" || fail "the 403 body does not say why"
for h in 'X-Forwarded-For: 10.0.99.10' 'X-Real-IP: 10.0.99.10' 'Forwarded: for=10.0.99.10'; do
    [ "$(ccode $L/api/v1/status 10.0.99.11 -H "$h")" = 403 ] && pass "$h from .11 is still 403" || fail "$h granted access"
done
[ "$(ccode $L/ 10.0.99.10)" = 200 ] && pass "the page itself is served to the allowed address" || fail "page not served to .10"
[ "$(code $B2/)" = 000 ] && pass "127.0.0.1 no longer has the listener" || fail "loopback still answers: $(code $B2/)"
WS=$(rc "$SOCK" -json show web)
echo "$WS" | python3 -c 'import json,sys; w=json.load(sys.stdin); sys.exit(0 if w["rejected"]>=4 and w["requests"]>w["rejected"] else 1)' \
    && pass "show web counts the rejections (rejected >= 4)" || fail "show web counters: $WS"
echo "$WS" | python3 -c 'import json,sys; w=json.load(sys.stdin); sys.exit(0 if w["listen"]==sys.argv[1] else 1)' "10.0.99.1:$P2" \
    && pass "show web reports the LAN address" || fail "show web listen: $(echo "$WS" | tr -d '\n ')"
rc "$SOCK" show web | grep -q 'allow 10.0.99.10/32' && pass "show web prints the allow-list" || fail "show web allow: $(rc "$SOCK" show web | head -1)"

section "off loopback, a web block without allow is refused at boot"
cat >"$RUNDIR/noallow.conf" <<EOF
system { hostname $T-x; web { listen 10.0.99.1; port $P3; } }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing { table main { } }
EOF
expect_reject_config "listen 10.0.99.1 with no allow-list is refused" "$RUNDIR/noallow.conf" "no .allow. list"
expect_fail "set listen 0.0.0.0 with the allow-list deleted is refused at commit" bash -c "
    '$TERACTL' -socket '$SOCK' set system web listen 0.0.0.0 && '$TERACTL' -socket '$SOCK' delete system web allow && '$TERACTL' -socket '$SOCK' commit"
rc "$SOCK" discard >/dev/null 2>&1 || rc "$SOCK" rollback candidate >/dev/null 2>&1 || true
[ "$(ccode $L/api/v1/status 10.0.99.10)" = 200 ] && pass "the running listener is untouched by the refused commit" || fail "the listener changed after a refused commit"

section "healthy"
bgp_established && pass "the BGP session is still up" || fail "BGP session lost during the run"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
