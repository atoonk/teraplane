#!/usr/bin/env bash
# 383 — Multiple wireguard interfaces on one daemon: wg0 in the main table
# and wg1 bound to a VRF, each with its own key, listen port and kernel peer.
# They must be fully independent — separate handshakes, separate counters —
# and the VRF binding must hold: wg1's decrypted traffic looks up in ITS
# table, so wg0's world is unreachable from it. Proves the implementation is
# not a singleton in disguise.
#
#   [teraplane: wg0 10.9.0.1@:51820 (main) | wg1 10.10.0.1@:51830 (vrf red)]
#        ═ veth ═ [netns: kernel wgk0 10.9.0.2, wgk1 10.10.0.2]
source "$(dirname "$0")/../lib/common.sh"
T=e383
SOCK="$RUNDIR/wg.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }

R0_PRIV=$(wg genkey); R0_PUB=$(echo "$R0_PRIV" | wg pubkey)
R1_PRIV=$(wg genkey); R1_PUB=$(echo "$R1_PRIV" | wg pubkey)
P0_PRIV=$(wg genkey); P0_PUB=$(echo "$P0_PRIV" | wg pubkey)
P1_PRIV=$(wg genkey); P1_PUB=$(echo "$P1_PRIV" | wg pubkey)

section "Topology: one daemon, two wireguard interfaces, two kernel peers"
nsadd $T-p
vlink ${T}u $T-p u0
innns $T-p ip addr add 192.0.2.2/24 dev u0

cat >"$RUNDIR/wg.conf" <<EOF
system { hostname ${T}-r; }
interfaces {
    ${T}u { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $R0_PRIV;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer p0 { public-key $P0_PUB; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
    wg1 {
        driver wireguard;
        wireguard {
            private-key $R1_PRIV;
            listen-port 51830;
            listen-address 192.0.2.1;
            peer p1 { public-key $P1_PUB; endpoint 192.0.2.2:51831; allowed-ips [ 10.10.0.2/32 ]; }
        }
        address 10.10.0.1/24;
        table red;
    }
}
routing { table main { } table red { } }
EOF
start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

kpeer() { # <dev> <priv> <port> <addr> <router-port>
    local kf="$RUNDIR/$1.key"; echo "$2" >"$kf"; chmod 600 "$kf"
    innns $T-p ip link add "$1" type wireguard
    local rpub="$R0_PUB"; [ "$5" = 51830 ] && rpub="$R1_PUB"
    innns $T-p wg set "$1" private-key "$kf" listen-port "$3" \
        peer "$rpub" endpoint 192.0.2.1:$5 allowed-ips 10.9.0.0/24,10.10.0.0/24
    innns $T-p ip addr add "$4" dev "$1"
    innns $T-p ip link set "$1" up
}
kpeer wgk0 "$P0_PRIV" 51821 10.9.0.2/24  51820
kpeer wgk1 "$P1_PRIV" 51831 10.10.0.2/24 51830
pass "two kernel peers configured against two router identities"

section "Both tunnels pass traffic independently"
expect_ping "peer p0 -> wg0 address (main table)" $T-p 10.9.0.1
expect_ping "peer p1 -> wg1 address (vrf red)"    $T-p 10.10.0.1

section "Interfaces are independent: keys, peers, counters"
WGJSON=$(api "$SOCK" http://x/v1/state/wireguard)
echo "$WGJSON" | python3 -c '
import json,sys
doc = json.load(sys.stdin)
ifs = {i["interface"]: i for i in doc.get("result", doc)["interfaces"]}
assert set(ifs) == {"wg0","wg1"}, list(ifs)
assert ifs["wg0"]["publicKey"] != ifs["wg1"]["publicKey"], "the two interfaces share an identity"
assert ifs["wg0"]["listenPort"] == 51820 and ifs["wg1"]["listenPort"] == 51830
for n, want in (("wg0","p0"), ("wg1","p1")):
    peers = ifs[n].get("peers") or []
    assert len(peers) == 1 and peers[0]["name"] == want, (n, peers)
    assert peers[0].get("lastHandshake"), f"{n}: no handshake"
    assert peers[0]["rxBytes"] > 0, f"{n}: peer counters flat"
assert ifs["wg0"]["rxPackets"] > 0 and ifs["wg1"]["rxPackets"] > 0
' && pass "state shows two independent interfaces, each with its own handshake and counters" \
  || fail "independence assertions: $WGJSON"

section "VRF isolation: wg1 traffic looks up in table red, not main"
# Steer a probe for wg0's address through P1'S session (more-specific route),
# sourced from p1's tunnel address so wg1's allowed-ips accept it. It arrives
# on wg1, looks up in table red — where the main-table world does not exist —
# and must die there.
innns $T-p ip route add 10.9.0.1/32 dev wgk1 src 10.10.0.2
if innns $T-p ping -c1 -W1 10.9.0.1 >/dev/null 2>&1; then
    fail "wg1 (vrf red) reached a main-table address"
else
    pass "vrf red cannot reach the main-table wg0 address"
fi
# And the same probe was not silently eaten by the tunnel: p1 itself still works.
innns $T-p ping -c1 -W1 10.10.0.1 >/dev/null 2>&1 && pass "wg1 still healthy after the cross-VRF probe" || fail "wg1 broke"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
