#!/usr/bin/env bash
# 434 — IPv6-only outer transport must engage both WireGuard inline crypto
# fast paths.  385 proves the IPv4 outer path; this catches a fast path that
# forwards IPv6 only through wireguard-go's fallback goroutines.
#
# [teraplane: wg0 2001:db8:9::1 @2001:db8:feed::1:51820] == veth ==
# [netns: kernel wg 2001:db8:9::2]
source "$(dirname "$0")/../lib/common.sh"
T=e434
SOCK="$RUNDIR/wg.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }
ip link add ${T}probe type wireguard 2>/dev/null || { echo "SKIP: kernel wireguard unavailable"; exit "$E2E_SKIP"; }
ip link del ${T}probe

ROUTER_PRIV=$(wg genkey); ROUTER_PUB=$(echo "$ROUTER_PRIV" | wg pubkey)
PEER_PRIV=$(wg genkey); PEER_PUB=$(echo "$PEER_PRIV" | wg pubkey)

wgconf() {
cat >"$RUNDIR/wg.conf" <<EOF
system { hostname ${T}-r; }
interfaces {
    ${T}u { driver afpacket; address 2001:db8:feed::1/64; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $ROUTER_PRIV;
            listen-port 51820;
            listen-address6 2001:db8:feed::1;
            peer kernel { public-key $PEER_PUB; endpoint "[2001:db8:feed::2]:51821"; allowed-ips [ 2001:db8:9::2/128 ]; }
        }
        address 2001:db8:9::1/64;
    }
}
routing { table main { } }
EOF
}

peer_up() {
    innns $T-p ip link add wgk0 type wireguard
    innns $T-p wg set wgk0 private-key "$KEYF" listen-port 51821 \
        peer "$ROUTER_PUB" endpoint "[2001:db8:feed::1]:51820" allowed-ips 2001:db8:9::/64
    innns $T-p ip -6 addr add 2001:db8:9::2/64 dev wgk0 nodad
    innns $T-p ip link set wgk0 up
}

wgstat() { # <field> — read one counter from /v1/state/wireguard
    api "$SOCK" http://x/v1/state/wireguard | python3 -c '
import json,sys
doc = json.load(sys.stdin)
st = doc.get("result", doc)["interfaces"][0]
print(st.get("'"$1"'", 0))'
}

section "IPv6 outer topology + kernel peer"
nsadd $T-p
vlink ${T}u $T-p u0
innns $T-p ip -6 addr add 2001:db8:feed::2/64 dev u0 nodad
KEYF="$RUNDIR/peer.key"; echo "$PEER_PRIV" >"$KEYF"; chmod 600 "$KEYF"
peer_up
wgconf

section "Fast paths ON: IPv6 outer transport engages decrypt and encrypt"
start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
expect_ping6 "peer -> router across IPv6 WireGuard" $T-p 2001:db8:9::1
innns $T-p ping -6 -c 50 -i 0.01 -W1 2001:db8:9::1 >/dev/null 2>&1
DEC=$(wgstat fastPathDecrypted); ENC=$(wgstat txFastPathEncrypted)
[ "${DEC:-0}" -gt 40 ] && pass "RX fast path engaged over IPv6 outer (decrypted=$DEC)" \
  || fail "RX fast path not engaging: decrypted=$DEC punted=$(wgstat fastPathPunted)"
[ "${ENC:-0}" -gt 40 ] && pass "TX fast path engaged over IPv6 outer (encrypted=$ENC)" \
  || fail "TX fast path not engaging: encrypted=$ENC punted=$(wgstat txFastPathPunted)"
[ "$(wgstat fastPathFailed)" = 0 ] && pass "no IPv6-outer inline AEAD failures" || fail "inline AEAD failures: $(wgstat fastPathFailed)"
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"

section "Fast paths OFF: IPv6 outer slow path still forwards"
TERAPLANE_WG_FASTPATH=0 TERAPLANE_WG_TX_FASTPATH=0 \
    start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
innns $T-p ip link del wgk0
peer_up
expect_ping6 "peer -> router with IPv6 fast paths disabled" $T-p 2001:db8:9::1
innns $T-p ping -6 -c 20 -i 0.01 -W1 2001:db8:9::1 >/dev/null 2>&1
[ "$(wgstat fastPathDecrypted)" = 0 ] && pass "RX fast path stayed off" || fail "RX fast path ran while disabled"
[ "$(wgstat txFastPathEncrypted)" = 0 ] && pass "TX fast path stayed off" || fail "TX fast path ran while disabled"
RX=$(wgstat rxPackets)
[ "${RX:-0}" -gt 15 ] && pass "slow path carried IPv6 traffic (rxPackets=$RX)" || fail "slow path barely forwarded: rxPackets=$RX"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
