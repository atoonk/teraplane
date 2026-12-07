#!/usr/bin/env bash
# 386 — Failure behavior: every sharp edge must produce an understandable
# validation error or clean runtime state — never a panic, a wedge, or a
# silent success. Covers the config-reject battery (bad keys, duplicate
# ports, endpoint families, the endpoint-into-own-tunnel loop guard, a route
# in the wrong VRF) and the runtime cases: a peer
# with the wrong public key never handshakes and never passes traffic, and a
# peer with an unreachable endpoint stays quietly down without disturbing a
# healthy peer beside it.
source "$(dirname "$0")/../lib/common.sh"
T=e386
SOCK="$RUNDIR/wg.sock"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }

R_PRIV=$(wg genkey); R_PUB=$(echo "$R_PRIV" | wg pubkey)
P_PRIV=$(wg genkey); P_PUB=$(echo "$P_PRIV" | wg pubkey)
X_PRIV=$(wg genkey); X_PUB=$(echo "$X_PRIV" | wg pubkey)   # the "wrong" identity

# conf <file> <wg-block-body> [extra-routing]
conf() {
cat >"$1" <<EOF
system { hostname ${T}; }
interfaces {
    ${T}u { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
$2
        }
        address 10.9.0.1/24;
    }
}
routing { table main { ${3:-} } }
EOF
}

section "Topology (shared by every case below)"
nsadd $T-p
vlink ${T}u $T-p u0
innns $T-p ip addr add 192.0.2.2/24 dev u0
pass "underlay ready"

section "Validation rejects each misconfiguration with a nameable reason"
conf "$RUNDIR/badkey.conf" "            private-key notakey; listen-port 51820; listen-address 192.0.2.1;"
expect_reject_config "a malformed private key" "$RUNDIR/badkey.conf" "not a valid key"

conf "$RUNDIR/nokey.conf" "            listen-port 51820; listen-address 192.0.2.1;"
expect_reject_config "a missing private key" "$RUNDIR/nokey.conf" "requires private-key"

conf "$RUNDIR/noport.conf" "            private-key $R_PRIV; listen-address 192.0.2.1;"
expect_reject_config "a missing listen-port" "$RUNDIR/noport.conf" "requires a listen-port"

conf "$RUNDIR/foreignaddr.conf" "            private-key $R_PRIV; listen-port 51820; listen-address 198.51.100.9;"
expect_reject_config "a listen-address the router does not own" "$RUNDIR/foreignaddr.conf" "not a configured interface address"

conf "$RUNDIR/v6ep.conf" "            private-key $R_PRIV; listen-port 51820; listen-address 192.0.2.1;
            peer x { public-key $P_PUB; endpoint \"[2001:db8::9]:51820\"; }"
expect_reject_config "a v6 endpoint without listen-address6" "$RUNDIR/v6ep.conf" "requires listen-address6"

conf "$RUNDIR/loop.conf" "            private-key $R_PRIV; listen-port 51820; listen-address 192.0.2.1;
            peer x { public-key $P_PUB; endpoint 203.0.113.9:51820; allowed-ips [ 10.2.0.0/16 ]; }" \
     "route 203.0.113.0/24 { tunnel wg0; }"
expect_reject_config "an endpoint routed back through its own tunnel" "$RUNDIR/loop.conf" "routed back through wireguard interface"

conf "$RUNDIR/dup.conf" "            private-key $R_PRIV; listen-port 51820; listen-address 192.0.2.1;"
python3 - "$RUNDIR/dup.conf" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
wg1 = s[s.index("    wg0 {"):s.index("    }\n}")].replace("wg0", "wg1").replace("10.9.0.1/24", "10.10.0.1/24")
s = s.replace("}\nrouting", wg1 + "    }\n}\nrouting", 1)
open(p, "w").write(s)
PYEOF
expect_reject_config "two interfaces claiming one listen port" "$RUNDIR/dup.conf" "already claimed by interface"

conf "$RUNDIR/wrongtable.conf" "            private-key $R_PRIV; listen-port 51820; listen-address 192.0.2.1;
            peer x { public-key $P_PUB; endpoint 203.0.113.9:51820; allowed-ips [ 10.2.0.0/16 ]; }"
python3 - "$RUNDIR/wrongtable.conf" <<'PYEOF'
import sys
p = sys.argv[1]
s = open(p).read()
import re as _re
s = _re.sub(r"routing \{ table main \{\s*\} \}",
            "routing { table main { } table red { route 10.2.0.0/16 { tunnel wg0; } } }", s)
open(p, "w").write(s)
PYEOF
expect_reject_config "a tunnel route outside the interface's own table" "$RUNDIR/wrongtable.conf" "must live in the interface's own table"

section "Runtime: a wrong-key peer and an unreachable peer beside a healthy one"
cat >"$RUNDIR/wg.conf" <<EOF
system { hostname ${T}-r; }
interfaces {
    ${T}u { driver afpacket; address 192.0.2.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $R_PRIV;
            listen-port 51820;
            listen-address 192.0.2.1;
            peer good      { public-key $P_PUB; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
            peer imposter  { public-key $X_PUB; endpoint 192.0.2.2:51822; allowed-ips [ 10.9.0.3/32 ]; }
            peer nowhere   { public-key $(wg genkey | wg pubkey); endpoint 192.0.2.77:51999; allowed-ips [ 10.9.0.4/32 ]; persistent-keepalive 2; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/wg.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

KF="$RUNDIR/good.key"; echo "$P_PRIV" >"$KF"; chmod 600 "$KF"
innns $T-p ip link add wgk0 type wireguard
innns $T-p wg set wgk0 private-key "$KF" listen-port 51821 \
    peer "$R_PUB" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.0/24
innns $T-p ip addr add 10.9.0.2/24 dev wgk0
innns $T-p ip link set wgk0 up

# "imposter" is a device at good's address (another port) whose key the router
# does not know: its handshakes must be ignored, AND they must not move good's
# endpoint. The endpoint follows a peer's AUTHENTICATED packets only (standard
# WireGuard roaming, since the zx2c4 fork); an unauthenticated initiation from
# the same address is exactly what must not steer it.
#
# (Until 2026-10-31 this device held good's own private key. On the old fork,
# which never moved endpoints, that was ignored; on standard WireGuard whoever
# holds the key IS the peer, so the second device took the session over and
# the "undisturbed" ping below failed. That is correct WireGuard behaviour,
# not a defect: a private key is an identity and must not be shared.)
KFI="$RUNDIR/imp.key"; wg genkey >"$KFI"; chmod 600 "$KFI"
innns $T-p ip link add wgki type wireguard
innns $T-p wg set wgki private-key "$KFI" listen-port 51822 \
    peer "$R_PUB" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.0/24
innns $T-p ip addr add 10.9.0.3/32 dev wgki
innns $T-p ip link set wgki up
innns $T-p ip route add 10.9.0.1/32 dev wgk0 src 10.9.0.2 metric 5

expect_ping "the healthy peer works" $T-p 10.9.0.1
innns $T-p ip route add 10.9.0.99/32 dev wgki src 10.9.0.3
innns $T-p ping -c2 -W1 10.9.0.99 >/dev/null 2>&1 || true   # imposter hammers handshakes

sleep 3   # let 'nowhere' burn a few keepalive/handshake attempts at its blackhole
WGJSON=$(api "$SOCK" http://x/v1/state/wireguard)
echo "$WGJSON" | python3 -c '
import json,sys
doc = json.load(sys.stdin)
st = doc.get("result", doc)["interfaces"][0]
peers = {p["name"]: p for p in st.get("peers") or []}
assert set(peers) == {"good","imposter","nowhere"}, list(peers)
assert peers["good"].get("lastHandshake"), "healthy peer lost its handshake"
assert not peers["imposter"].get("lastHandshake"), "a wrong-key peer completed a handshake"
assert peers["imposter"]["rxBytes"] == 0, "payload accepted from a wrong-key peer"
assert not peers["nowhere"].get("lastHandshake"), "the blackholed peer reports a handshake"
assert peers["good"].get("endpoint") == "192.0.2.2:51821", "an unauthenticated device moved good'"'"'s endpoint: %r" % peers["good"].get("endpoint")
' && pass "state is honest: good has a handshake and its endpoint, imposter and nowhere have none" \
  || fail "state assertions: $WGJSON"
expect_ping "the healthy peer is undisturbed by its broken neighbors" $T-p 10.9.0.1

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
