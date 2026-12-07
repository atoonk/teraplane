#!/usr/bin/env bash
# 385 — Static WireGuard inline-crypto fast paths: under real traffic against
# a KERNEL wireguard peer, the RX fast path (inline decrypt on the forwarding
# worker) and TX fast path (inline encrypt) must ENGAGE — counters climbing,
# not merely traffic flowing — and with both env-disabled the same topology
# must still forward on wireguard-go's goroutine slow path with the fast-path
# counters flat at zero. A fast path that silently stops engaging is the
# failure mode that costs the most; this pins engagement itself.
#
#   [teraplane: wg0 10.9.0.1 @192.0.2.1:51820] ═ veth ═ [netns: kernel wg 10.9.0.2]
source "$(dirname "$0")/../lib/common.sh"
T=e385
SOCK="$RUNDIR/wg.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }
ip link add ${T}probe type wireguard 2>/dev/null || { echo "SKIP: kernel wireguard unavailable"; exit "$E2E_SKIP"; }
ip link del ${T}probe

ROUTER_PRIV=$(wg genkey); ROUTER_PUB=$(echo "$ROUTER_PRIV" | wg pubkey)
PEER_PRIV=$(wg genkey);   PEER_PUB=$(echo "$PEER_PRIV" | wg pubkey)

wgconf() {
cat >"$RUNDIR/wg.conf" <<EOF
system { hostname ${T}-r; }
interfaces {
    ${T}u { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $ROUTER_PRIV;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer kernel { public-key $PEER_PUB; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
EOF
}

peer_up() {
    innns $T-p ip link add wgk0 type wireguard
    innns $T-p wg set wgk0 private-key "$KEYF" listen-port 51821 \
        peer "$ROUTER_PUB" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.0/24
    innns $T-p ip addr add 10.9.0.2/24 dev wgk0
    innns $T-p ip link set wgk0 up
}

wgstat() { # <field> — read one counter from /v1/state/wireguard
    api "$SOCK" http://x/v1/state/wireguard | python3 -c '
import json,sys
doc = json.load(sys.stdin)
st = doc.get("result", doc)["interfaces"][0]
print(st.get("'"$1"'", 0))'
}

section "Topology + kernel peer"
nsadd $T-p
vlink ${T}u $T-p u0
innns $T-p ip addr add 192.0.2.2/24 dev u0
KEYF="$RUNDIR/peer.key"; echo "$PEER_PRIV" >"$KEYF"; chmod 600 "$KEYF"
peer_up
wgconf

section "Fast paths ON (the default): traffic engages both directions inline"
start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_ping "peer -> router across the tunnel" $T-p 10.9.0.1
# Real load, both directions (each ping is one decrypt AND one encrypt).
innns $T-p ping -c 50 -i 0.01 -W1 10.9.0.1 >/dev/null 2>&1
DEC=$(wgstat fastPathDecrypted); ENC=$(wgstat txFastPathEncrypted)
[ "${DEC:-0}" -gt 40 ] && pass "RX fast path engaged (decrypted=$DEC of ~50)" \
  || fail "RX fast path not engaging: decrypted=$DEC punted=$(wgstat fastPathPunted)"
[ "${ENC:-0}" -gt 40 ] && pass "TX fast path engaged (encrypted=$ENC of ~50)" \
  || fail "TX fast path not engaging: encrypted=$ENC punted=$(wgstat txFastPathPunted)"
[ "$(wgstat fastPathFailed)" = 0 ] && pass "no AEAD failures inline" || fail "inline AEAD failures: $(wgstat fastPathFailed)"
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"

section "Fast paths OFF: the slow path still forwards, counters stay zero"
TERAPLANE_WG_FASTPATH=0 TERAPLANE_WG_TX_FASTPATH=0 \
    start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
# The restarted daemon has fresh keys-in-negotiation; the kernel peer would
# keep its cached session until its own rekey timeout (~15s). Recreate the
# peer device so a fresh handshake happens immediately.
innns $T-p ip link del wgk0
peer_up
expect_ping "peer -> router with fast paths disabled" $T-p 10.9.0.1
innns $T-p ping -c 20 -i 0.01 -W1 10.9.0.1 >/dev/null 2>&1
[ "$(wgstat fastPathDecrypted)" = 0 ] && pass "RX fast path stayed off (kill-switch honored)" \
  || fail "RX fast path ran while disabled"
[ "$(wgstat txFastPathEncrypted)" = 0 ] && pass "TX fast path stayed off" \
  || fail "TX fast path ran while disabled"
RX=$(wgstat rxPackets)
[ "${RX:-0}" -gt 15 ] && pass "slow path carried the traffic (rxPackets=$RX)" \
  || fail "slow path barely forwarded: rxPackets=$RX"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
