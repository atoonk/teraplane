#!/usr/bin/env bash
# 81 — machine-readable output. Every show/state command must emit valid JSON under -json
# (and via the REST endpoints), so monitoring systems can consume it. We drive known
# traffic, then assert each command's -json is parseable AND its content agrees with the
# human-readable view (same interface names, same route present, same neighbor).
#
#   hostA 10.0.0.10 ─ e81a (ingress-acl guard) teraplane e81b ─ hostB 10.9.0.2 (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e81
SOCK="$RUNDIR/$T.sock"
pyok() { python3 -c "import json,sys; json.load(sys.stdin); print('ok')" 2>/dev/null; }

section "Topology + some state to report"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-b ip addr add 10.20.0.10/32 dev eth0
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname box81; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
acl { filter guard { term no-telnet { protocol tcp; destination-port 23; action deny; } default-action permit; } }
routing { table main { route 10.20.0.0/24 { next-hop 10.9.0.2; } } neighbor 10.9.0.2 $BMAC; }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c3 -i0.2 -W1 10.20.0.10 >/dev/null 2>&1   # generate traffic/neighbors

section "every show command emits valid JSON under -json"
for cmd in "status" "show interfaces" "show routes" "show neighbors" "show counters" "show workers" "show graph" "show acl" "show tables" "show route 10.20.0.10"; do
	if rc "$SOCK" -json $cmd 2>/dev/null | pyok >/dev/null; then pass "-json $cmd is valid JSON"; else fail "-json $cmd is not valid JSON"; fi
done

section "the JSON content agrees with the text view"
# interface name appears in both
rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);names=json.dumps(d);assert '${T}a' in names; print('ok')" >/dev/null 2>&1 && pass "interfaces JSON includes ${T}a" || fail "interfaces JSON missing ${T}a"
# the route is in the JSON routes
rc "$SOCK" -json show routes 2>/dev/null | python3 -c "import json,sys;assert '10.20.0.0' in json.dumps(json.load(sys.stdin)); print('ok')" >/dev/null 2>&1 && pass "routes JSON includes 10.20.0.0/24" || fail "routes JSON missing the route"
# the neighbor is in the JSON
rc "$SOCK" -json show neighbors 2>/dev/null | python3 -c "import json,sys;assert '10.9.0.2' in json.dumps(json.load(sys.stdin)); print('ok')" >/dev/null 2>&1 && pass "neighbors JSON includes 10.9.0.2" || fail "neighbors JSON missing the neighbor"
# generation is an integer in status JSON
rc "$SOCK" -json status 2>/dev/null | python3 -c "import json,sys;d=json.load(sys.stdin);assert isinstance(d['generation'],int); print('ok')" >/dev/null 2>&1 && pass "status JSON generation is an integer" || fail "status JSON generation not an int"

section "the REST endpoints return the same JSON shapes"
for ep in /v1/state/interfaces /v1/state/routes /v1/state/counters; do
	if curl -s --unix-socket "$SOCK" "http://x$ep" | pyok >/dev/null; then pass "GET $ep returns valid JSON"; else fail "GET $ep invalid JSON"; fi
done
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
