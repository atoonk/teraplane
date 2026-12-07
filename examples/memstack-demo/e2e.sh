#!/usr/bin/env bash
# End-to-end for the netstack-over-memif SDK: HTTP between two memstack apps
# through a routed Teraplane daemon, no kernel networking in the datapath, ARP
# resolved for real on both sides. Rootless.
#
#   get(10.244.0.2) --m0.sock--> teraplane routes 10.244.0/24 <-> 10.244.1/24 <--m1.sock-- serve(10.244.1.2)
#
# Usage: ./e2e.sh
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$REPO/bin"
RUN="$(mktemp -d /tmp/memstack-e2e.XXXXXX)"
M0="$RUN/m0.sock"; M1="$RUN/m1.sock"
PASS=0; FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
cleanup() { kill "${SRV:-}" "${TERAPLANE:-}" 2>/dev/null; rm -rf "$RUN"; }
trap cleanup EXIT INT TERM

echo "== build =="
( cd "$REPO" && go build -o "$BIN/teraplane" ./cmd/teraplane \
	&& go build -o "$BIN/teractl" ./cmd/teractl \
	&& go build -o "$BIN/memstack-demo" ./examples/memstack-demo ) || exit 1

cat >"$RUN/teraplane.conf" <<EOF
system { hostname memstack-e2e; }
interfaces {
    m0 { driver memif; memif { socket $M0; id 0; role master; mode ethernet; ring-size 1024; } mac 02:fe:00:00:00:10; address 10.244.0.1/24; }
    m1 { driver memif; memif { socket $M1; id 0; role master; mode ethernet; ring-size 1024; } mac 02:fe:00:00:00:11; address 10.244.1.1/24; }
}
routing { table main { } }
EOF
"$BIN/teraplane" -config "$RUN/teraplane.conf" -socket "$RUN/g.sock" -state-dir "$RUN/state" \
	-log-level info >"$RUN/teraplane.log" 2>&1 &
TERAPLANE=$!
for i in $(seq 1 40); do [ -S "$M0" ] && [ -S "$M1" ] && break; sleep 0.1; done
[ -S "$M0" ] && ok "daemon up with two memif masters" || { bad "daemon did not come up"; exit 1; }

"$BIN/memstack-demo" serve -socket "$M1" -addr 10.244.1.2/24 -gw 10.244.1.1 -port 8080 \
	>"$RUN/serve.log" 2>&1 &
SRV=$!
sleep 1

echo "== request across the routed graph =="
OUT=$("$BIN/memstack-demo" get -socket "$M0" -addr 10.244.0.2/24 -gw 10.244.0.1 \
	-url http://10.244.1.2:8080/hello 2>/dev/null)
echo "$OUT" | grep -q "HTTP 200 OK" && ok "HTTP 200 over memif" || bad "no 200: $OUT"
echo "$OUT" | grep -q "hello from the memif fast tier" && ok "served body arrived intact" \
	|| bad "body mismatch: $OUT"

echo "== both endpoints resolved by real ARP (no static neighbors configured) =="
NEI=$("$BIN/teractl" -socket "$RUN/g.sock" show neighbors 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
echo "$NEI" | grep -q "10.244.0.2 .*learned" && ok "client learned via ARP" || bad "client not in neighbor table"
echo "$NEI" | grep -q "10.244.1.2 .*learned" && ok "server learned via ARP" || bad "server not in neighbor table"

echo "== bulk TCP throughput (256MB through the graph) =="
BULK=$("$BIN/memstack-demo" get -socket "$M0" -addr 10.244.0.2/24 -gw 10.244.0.1 \
	-url "http://10.244.1.2:8080/bulk?n=268435456" 2>/dev/null)
echo "  $BULK"
echo "$BULK" | grep -q "HTTP 200 OK  268435456 bytes" && ok "bulk transfer complete + size exact" \
	|| bad "bulk failed: $BULK"

echo ""
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" = 0 ] || exit 1
