#!/usr/bin/env bash
# 363 — the tailscale TX DATAPATH, the half that historically rotted unnoticed:
# a LAN host behind the router pushes UDP to a real peer, so the ROUTER is the
# side that ENCRYPTS. Runs with the DEFAULT configuration on purpose: the TX
# inline-encrypt fast path is on by default (docs/RESULTS-TAILSCALE-TX-DEFAULT
# .md), and this scenario is what pins that default -- it asserts the inline
# path both carried the traffic (txFastPathEncrypted > 0) and delivered it
# (the peer counts what it decrypts), so a regression to the slow path fails
# the suite instead of shipping as a silent 33x throughput loss. 362 is the
# receive twin (and pins that =0 still disables); together they cover both
# datapath directions on every suite run.
source "$(dirname "$0")/../lib/common.sh"
build_ts_binaries
T=e363
SOCK="$RUNDIR/$T.sock"

# DEFAULT configuration under test: make sure no ambient override leaks in.
unset TERAPLANE_WG_TX_FASTPATH

section "Topology: LAN ns + dataplane outer-transport veth + local control"
nsadd ${T}h
vlink ${T}l ${T}h ${T}p
innns ${T}h ip addr add 10.63.0.2/24 dev ${T}p
innns ${T}h ip route add default via 10.63.0.1

ip link del ${T}t 2>/dev/null
ip link add ${T}t type veth peer name ${T}k
for l in ${T}t ${T}k; do ip link set $l up; ethtool -K $l tx off rx off >/dev/null 2>&1; done
ip addr add 198.51.100.99/24 dev ${T}k
_LINK+=(${T}t)

"$BIN/localcontrol" -host 127.0.0.1 -port 41363 -admin 127.0.0.1:9963 >"$RUNDIR/ctl.log" 2>&1 &
_PIDS+=("$!")
wait_for "local control server up" 15 grep -q "http://127.0.0.1:41363" "$RUNDIR/ctl.log"

KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-e363-not-real" >"$KEY"; chmod 0600 "$KEY"
cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.63.0.1/24; }
    ${T}t { driver afpacket; address 198.51.100.1/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname $T-rtr;
            ephemeral;
            auth-key-file $KEY;
            login-server http://127.0.0.1:41363;
            advertise-routes [ 10.63.0.0/24 ];
            port 42063;
            transport dataplane;
            transport-address 198.51.100.1;
        }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
pass "boots with a dataplane-transport ts0 (TX fast path armed)"

tscounter() {
	api "$SOCK" http://x/v1/state/tailscale | python3 -c '
import json,sys
s=json.load(sys.stdin)["result"]["interfaces"]
print((s[0] if s else {}).get("'"$1"'",0) if s else 0)'
}

section "Node comes online with the dataplane transport"
expect_eventually "node online, transport=dataplane" 60 sh -c \
	"curl -s --unix-socket $SOCK http://x/v1/state/tailscale | python3 -c '
import json,sys
s=json.load(sys.stdin)[\"result\"][\"interfaces\"]
ok=s and s[0].get(\"online\") and s[0].get(\"transport\")==\"dataplane\"
raise SystemExit(0 if ok else 1)'"

APPROVE=$(curl -s "http://127.0.0.1:9963/approve?hostname=$T-rtr&routes=10.63.0.0/24")
case "$APPROVE" in
*approved*) pass "advertised route approved: $APPROVE" ;;
*) fail "route approval failed: $APPROVE" ;;
esac

section "Pusher behind the router; peer downloads through the tunnel"
# serve -push learns the peer's inner address from its UDP hello, then pushes;
# every pushed datagram is one the ROUTER must encrypt.
innns ${T}h "$BIN/tsswarm" serve -listen 10.63.0.2:9001 -push -push-pps 2000 -size 300 \
	>"$RUNDIR/serve.log" 2>&1 &
_PIDS+=("$!")

"$BIN/tsswarm" load -control http://127.0.0.1:41363 -n 1 -prefix ${T}p$RANDOM \
	-target 10.63.0.2:9001 -udp -download -size 300 -duration 10s \
	-require-direct 45s -json >"$RUNDIR/load.json" 2>"$RUNDIR/load.log"
LOADRC=$?
GOT=$(python3 -c 'import json;print(json.load(open("'"$RUNDIR"'/load.json")).get("sentPkts",0))' 2>/dev/null || echo 0)
if [ "$LOADRC" = 0 ] && [ "${GOT:-0}" -ge 1000 ]; then
	pass "peer received $GOT datagrams through the encrypt path"
else
	fail "peer download failed (rc=$LOADRC received=$GOT); tail of load.log:"
	tail -5 "$RUNDIR/load.log" | sed 's/^/    /'
fi

section "The inline-encrypt proof"
TXE=$(tscounter txFastPathEncrypted); OTX=$(tscounter outerTx)
[ "$TXE" -gt 0 ] && pass "inline TX fast path encrypted ($TXE packets)" \
	|| fail "txFastPathEncrypted is 0: the default-on TX fast path did not engage"
[ "$OTX" -gt 0 ] && pass "ciphertext left via the dataplane outer transport (outerTx=$OTX)" \
	|| fail "outerTx is 0: nothing crossed the dataplane transport"
expect_show "fastpath-tx line renders in the CLI" "$SOCK" 'fastpath-tx inline [1-9]' -- show tailscale
info "tx punts: punted=$(tscounter txFastPathPunted) noRoute=$(tscounter txFastPathNoRoute) noSession=$(tscounter txFastPathNoSession) sendErr=$(tscounter txFastPathSendErr) noDevice=$(tscounter txFastPathNoDevice)"
finish
