#!/usr/bin/env bash
# 362 — the tailscale RX DATAPATH: a real peer (tsswarm against a local control
# server, no internet) sends UDP through a real WireGuard tunnel; the router
# terminates it on the DATAPLANE transport, the inline fast path decrypts, and
# the packets are forwarded to a LAN host behind the advertised route. This is
# the first scenario in this suite where ciphertext actually crosses a tunnel:
# 356-361 cover only the control plane. The counters this asserts
# (fastPathDecrypted, outerRx) only exist with `transport dataplane`, which is
# why the outer transport is a second veth and not the kernel path.
source "$(dirname "$0")/../lib/common.sh"
build_ts_binaries
T=e362
SOCK="$RUNDIR/$T.sock"

# Pin the TX fast path OFF (its own scenario is 363); this also lets us assert
# the gate actually gates. The TX path is ON by default now, so switching it off
# takes an explicit 0 -- unsetting would leave it running.
export TERAPLANE_WG_TX_FASTPATH=0

section "Topology: LAN ns + dataplane outer-transport veth + local control"
nsadd ${T}h
vlink ${T}l ${T}h ${T}p
innns ${T}h ip addr add 10.62.0.2/24 dev ${T}p
innns ${T}h ip route add default via 10.62.0.1

# The outer-transport wire: teraplane end (afpacket, no kernel IP) <-> kernel end
# (the peer's UDP socket lives in the root netns). Offloads off, as vlink does.
ip link del ${T}t 2>/dev/null
ip link add ${T}t type veth peer name ${T}k
for l in ${T}t ${T}k; do ip link set $l up; ethtool -K $l tx off rx off >/dev/null 2>&1; done
ip addr add 192.0.2.99/24 dev ${T}k
_LINK+=(${T}t)

"$BIN/localcontrol" -host 127.0.0.1 -port 41362 -admin 127.0.0.1:9962 >"$RUNDIR/ctl.log" 2>&1 &
_PIDS+=("$!")
wait_for "local control server up" 15 grep -q "http://127.0.0.1:41362" "$RUNDIR/ctl.log"

KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-e362-not-real" >"$KEY"; chmod 0600 "$KEY"
cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}l { driver afpacket; address 10.62.0.1/24; }
    ${T}t { driver afpacket; address 192.0.2.1/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname $T-rtr;
            ephemeral;
            auth-key-file $KEY;
            login-server http://127.0.0.1:41362;
            advertise-routes [ 10.62.0.0/24 ];
            port 42062;
            transport dataplane;
            transport-address 192.0.2.1;
        }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
pass "boots with a dataplane-transport ts0"

# One JSON read for any counter; every fastpath field is omitempty, so absent
# means 0 (never grep the JSON: 356 documents the SIGPIPE trap).
tsjson() { api "$SOCK" http://x/v1/state/tailscale; }
tscounter() {
	tsjson | python3 -c '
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

APPROVE=$(curl -s "http://127.0.0.1:9962/approve?hostname=$T-rtr&routes=10.62.0.0/24")
case "$APPROVE" in
*approved*) pass "advertised route approved: $APPROVE" ;;
*) fail "route approval failed: $APPROVE" ;;
esac

section "A UDP counter behind the router"
# Raw datagram counter (not nc, not http.server -- both are documented traps in
# this suite): appends the running count so the asserter can poll it.
cat >"$RUNDIR/sink.py" <<'PYEOF'
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.62.0.2", 9001))
n = 0
out = open(sys.argv[1], "w")
while True:
    s.recv(2048)
    n += 1
    if n % 100 == 0:
        out.seek(0); out.write(str(n) + "\n"); out.flush()
PYEOF
innns ${T}h python3 "$RUNDIR/sink.py" "$RUNDIR/rx.count" &
_PIDS+=("$!")

section "Peer sends 20k datagrams through the tunnel"
"$BIN/tsswarm" load -control http://127.0.0.1:41362 -n 1 -prefix ${T}p$RANDOM \
	-target 10.62.0.2:9001 -udp -size 300 -pps 2000 -duration 10s \
	-require-direct 45s -json >"$RUNDIR/load.json" 2>"$RUNDIR/load.log"
LOADRC=$?
SENT=$(python3 -c 'import json;print(json.load(open("'"$RUNDIR"'/load.json")).get("sentPkts",0))' 2>/dev/null || echo 0)
if [ "$LOADRC" = 0 ] && [ "${SENT:-0}" -gt 0 ]; then
	pass "peer loaded the tunnel on a DIRECT path ($SENT datagrams sent)"
else
	fail "peer load failed (rc=$LOADRC sent=$SENT); tail of load.log:"
	tail -5 "$RUNDIR/load.log" | sed 's/^/    /'
fi

section "Delivery and the inline-decrypt proof"
expect_eventually "LAN sink received >=1000 datagrams" 15 sh -c \
	"[ \"\$(cat '$RUNDIR/rx.count' 2>/dev/null || echo 0)\" -ge 1000 ]"

DEC=$(tscounter fastPathDecrypted); ORX=$(tscounter outerRx); TXE=$(tscounter txFastPathEncrypted)
[ "$DEC" -gt 0 ] && pass "inline RX fast path decrypted ($DEC packets)" \
	|| fail "fastPathDecrypted is 0: tunnel traffic did not take the inline decrypt path"
[ "$ORX" -gt 0 ] && pass "ciphertext crossed the dataplane outer transport (outerRx=$ORX)" \
	|| fail "outerRx is 0: the outer transport never saw the tunnel"
[ "$TXE" -eq 0 ] && pass "TX fast path stayed dark with its gate off (txFastPathEncrypted=0)" \
	|| fail "txFastPathEncrypted=$TXE with TERAPLANE_WG_TX_FASTPATH=0: the gate does not gate"
info "punted=$(tscounter fastPathPunted) failed=$(tscounter fastPathFailed) replayed=$(tscounter fastPathReplayed) unallowed=$(tscounter fastPathUnallowed)"
finish
