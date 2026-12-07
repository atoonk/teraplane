#!/usr/bin/env bash
# 380 — Static WireGuard: one teraplane daemon peered with KERNEL WireGuard in a
# netns (the interoperability proof: the far side is the reference
# implementation, configured with standard ip/wg tooling). Validates the
# handshake, tunnel-address and ROUTED connectivity both ways, the on-wire
# shape (only encrypted UDP on the underlay, no plaintext inner addresses),
# per-peer state on the API, and that the router side has no kernel wireguard
# device or UDP socket — the datapath is entirely the dataplane.
#
#   lan-host 10.99.0.5 ─ e380l ═ [teraplane: 10.99.0.1 | wg0 10.9.0.1 @192.0.2.1:51820]
#        ═ veth underlay 192.0.2.0/24 ═ [netns e380-p: kernel wg 10.9.0.2 + 10.77.0.1]
source "$(dirname "$0")/../lib/common.sh"
T=e380
SOCK="$RUNDIR/wg.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }
ip link add ${T}probe type wireguard 2>/dev/null || { echo "SKIP: kernel wireguard unavailable"; exit "$E2E_SKIP"; }
ip link del ${T}probe

section "Topology: LAN namespace, kernel-wireguard peer namespace, underlay"
nsadd $T-p
nsadd $T-l
vlink ${T}u $T-p u0     # underlay: daemon <-> peer namespace
vlink ${T}l $T-l l0     # LAN behind the router
innns $T-p ip addr add 192.0.2.2/24 dev u0
innns $T-l ip addr add 10.99.0.5/24 dev l0
innns $T-l ip route add default via 10.99.0.1

ROUTER_PRIV=$(wg genkey); ROUTER_PUB=$(echo "$ROUTER_PRIV" | wg pubkey)
PEER_PRIV=$(wg genkey);   PEER_PUB=$(echo "$PEER_PRIV" | wg pubkey)

cat >"$RUNDIR/wg.conf" <<EOF
system { hostname ${T}-r; }
interfaces {
    ${T}u { driver afpacket; address 192.0.2.1/24; }
    ${T}l { driver afpacket; address 10.99.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $ROUTER_PRIV;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer kernel {
                public-key $PEER_PUB;
                endpoint 192.0.2.2:51821;
                allowed-ips [ 10.9.0.2/32 10.77.0.0/24 ];
            }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { route 10.77.0.0/24 { tunnel wg0; } } }
EOF
start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Kernel WireGuard peer (standard ip/wg tooling)"
KEYF="$RUNDIR/peer.key"; echo "$PEER_PRIV" >"$KEYF"; chmod 600 "$KEYF"
innns $T-p ip link add wgk0 type wireguard
innns $T-p wg set wgk0 private-key "$KEYF" listen-port 51821 \
    peer "$ROUTER_PUB" endpoint 192.0.2.1:51820 \
    allowed-ips 10.9.0.0/24,10.99.0.0/24 persistent-keepalive 5
innns $T-p ip addr add 10.9.0.2/24 dev wgk0
innns $T-p ip link set wgk0 up
innns $T-p ip addr add 10.77.0.1/32 dev lo
innns $T-p ip route add 10.99.0.0/24 dev wgk0
pass "kernel peer configured"

section "Connectivity: tunnel addresses and routed traffic, both directions"
expect_ping "peer -> router tunnel address (kernel initiates)" $T-p 10.9.0.1
expect_ping "lan -> peer network (router encrypts + initiates)" $T-l 10.77.0.1
expect_eventually "peer network -> lan host (peer encrypts)" 10 \
    innns $T-p ping -c1 -W1 -I 10.77.0.1 10.99.0.5

section "On-wire: only encrypted WireGuard UDP crosses the underlay"
CAP="$RUNDIR/u.pcap"; capture root ${T}u "" "$CAP"
innns $T-l ping -c3 -i 0.2 -W1 10.77.0.1 >/dev/null 2>&1
innns $T-p ping -c3 -i 0.2 -W1 -I 10.77.0.1 10.99.0.5 >/dev/null 2>&1
stop_capture
pcap_has  "underlay carries UDP between the two endpoints on 51820" "$CAP" "192\.0\.2\.[12]\.51820|51820.*192\.0\.2\.[12]"
pcap_lacks "no plaintext inner source on the wire (10.77.0.1)" "$CAP" "10\.77\.0\.1"
pcap_lacks "no plaintext inner source on the wire (10.99.0.5)" "$CAP" "10\.99\.0\.5"
pcap_lacks "no plaintext tunnel addresses on the wire" "$CAP" "10\.9\.0\.[12]"

section "State API: peer, handshake, counters"
WGJSON=$(api "$SOCK" http://x/v1/state/wireguard)
echo "$WGJSON" | python3 -c '
import json,sys
doc = json.load(sys.stdin)
st = doc.get("result", doc)["interfaces"][0]
assert st["interface"] == "wg0", st
assert st["publicKey"] == "'"$ROUTER_PUB"'", "router public key not derived"
peers = st.get("peers") or []
assert len(peers) == 1 and peers[0]["name"] == "kernel", peers
assert peers[0].get("lastHandshake"), "no handshake recorded"
assert peers[0]["rxBytes"] > 0 and peers[0]["txBytes"] > 0, peers[0]
assert st["rxPackets"] > 0 and st["txPackets"] > 0, "inner counters flat"
assert st["outerRx"] > 0 and st["outerTx"] > 0, "outer counters flat"
' && pass "state API reports peer, handshake and moving counters" \
  || fail "state API assertions: $WGJSON"

section "CLI: show wireguard"
expect_show "show wireguard lists wg0"            "$SOCK" "wg0" -- show wireguard
expect_show "show wireguard names the peer"        "$SOCK" "kernel" -- show wireguard
expect_show "show wireguard shows a handshake age" "$SOCK" "ago" -- show wireguard
expect_show "show wg is the short alias"           "$SOCK" "wg0" -- show wg

section "No key material anywhere outside the config text"
SHOWOUT=$(rc "$SOCK" show wireguard 2>&1)
echo "$SHOWOUT" | grep -qF "$ROUTER_PRIV" && fail "show wireguard leaks the private key" \
  || pass "show wireguard is free of the private key"
echo "$WGJSON" | grep -qF "$ROUTER_PRIV" && fail "the state API leaks the private key" \
  || pass "state API is free of the private key"
grep -qF "$ROUTER_PRIV" "$LASTLOG" && fail "the daemon log leaks the private key" \
  || pass "daemon log is free of the private key"

section "Dataplane-only: no kernel wireguard footprint on the router side"
WGDEVS=$(ip -d link show type wireguard 2>/dev/null)
[ -z "$WGDEVS" ] && pass "no kernel wireguard device in the root namespace" \
  || fail "kernel wireguard device exists: $WGDEVS"
TUNDEVS=$(ip -d link show type tun 2>/dev/null)
[ -z "$TUNDEVS" ] && pass "no TUN device in the root namespace" \
  || fail "TUN device exists: $TUNDEVS"
SS=$(ss -lun 2>/dev/null)
echo "$SS" | grep -q ":51820 " && fail "kernel UDP socket bound on 51820: the transport must be the dataplane" \
  || pass "no kernel UDP socket on the listen port"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
