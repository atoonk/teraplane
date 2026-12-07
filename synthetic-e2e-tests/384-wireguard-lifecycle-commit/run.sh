#!/usr/bin/env bash
# 384 — Static WireGuard configuration lifecycle through the NORMAL config
# path (teractl set / commit / rollback, the persisted config file): adding a
# peer live must not disturb the existing peer's session, an endpoint change
# converges, deleting a peer stops exactly its traffic, rollback restores the
# peer set, and a daemon restart resumes from the committed config. The
# commits must all be SOFT — the surviving peer's handshake timestamp is the
# witness that the device was reconciled, not rebuilt.
#
#   [teraplane: wg0 10.9.0.1 @192.0.2.1:51820] ═ veth ═ [netns: kernel wg p1 10.9.0.2, p2 10.9.0.3]
source "$(dirname "$0")/../lib/common.sh"
T=e384
SOCK="$RUNDIR/wg.sock"
STATE="$RUNDIR/state"

command -v wg >/dev/null 2>&1 || { echo "SKIP: wireguard-tools (wg) not installed"; exit "$E2E_SKIP"; }
ip link add ${T}probe type wireguard 2>/dev/null || { echo "SKIP: kernel wireguard unavailable"; exit "$E2E_SKIP"; }
ip link del ${T}probe

ROUTER_PRIV=$(wg genkey); ROUTER_PUB=$(echo "$ROUTER_PRIV" | wg pubkey)
P1_PRIV=$(wg genkey); P1_PUB=$(echo "$P1_PRIV" | wg pubkey)
P2_PRIV=$(wg genkey); P2_PUB=$(echo "$P2_PRIV" | wg pubkey)

kpeer() { # <dev> <privkey> <listen-port> <addr> — kernel peer with policy route
    local dev="$1" priv="$2" port="$3" addr="$4"
    local kf="$RUNDIR/$dev.key"; echo "$priv" >"$kf"; chmod 600 "$kf"
    innns $T-p ip link add "$dev" type wireguard
    innns $T-p wg set "$dev" private-key "$kf" listen-port "$port" \
        peer "$ROUTER_PUB" endpoint 192.0.2.1:51820 allowed-ips 10.9.0.1/32
    innns $T-p ip addr add "$addr/32" dev "$dev"
    innns $T-p ip link set "$dev" up
    local tbl=$((200 + port % 100))
    innns $T-p ip route add 10.9.0.1/32 dev "$dev" table $tbl
    innns $T-p ip rule del from "$addr" 2>/dev/null || true
    innns $T-p ip rule add from "$addr" lookup $tbl
}

p1_hs() { # p1's last-handshake string from the state API ("" = none)
    api "$SOCK" http://x/v1/state/wireguard | python3 -c '
import json,sys
doc = json.load(sys.stdin)
for p in (doc.get("result", doc)["interfaces"][0].get("peers") or []):
    if p["name"] == "p1": print(p.get("lastHandshake",""))'
}

section "Boot with one peer"
nsadd $T-p
vlink ${T}u $T-p u0
innns $T-p ip addr add 192.0.2.2/24 dev u0
mkdir -p "$STATE"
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
            peer p1 { public-key $P1_PUB; endpoint 192.0.2.2:51821; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/wg.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
kpeer wgk1 "$P1_PRIV" 51821 10.9.0.2
innns $T-p ping -c1 -W2 -I 10.9.0.2 10.9.0.1 >/dev/null 2>&1 && pass "p1 -> router tunnel ping" || fail "p1 -> router tunnel ping"
HS1_BEFORE=$(p1_hs)
[ -n "$HS1_BEFORE" ] && pass "p1 handshake recorded" || fail "no p1 handshake in state"

section "Add p2 live (teractl set + commit): soft, p1 undisturbed"
expect_ok "set peer p2 public-key"  rc "$SOCK" set interfaces wg0 wireguard peer p2 public-key "$P2_PUB"
expect_ok "set peer p2 endpoint"    rc "$SOCK" set interfaces wg0 wireguard peer p2 endpoint 192.0.2.2:51822
expect_ok "set peer p2 allowed-ips" rc "$SOCK" set interfaces wg0 wireguard peer p2 allowed-ips 10.9.0.3/32
expect_ok "commit the peer add"     rc "$SOCK" commit -comment add-p2
kpeer wgk2 "$P2_PRIV" 51822 10.9.0.3
expect_eventually "p2 -> router across the tunnel" 15 \
    innns $T-p ping -c1 -W1 -I 10.9.0.3 10.9.0.1
innns $T-p ping -c1 -W2 -I 10.9.0.2 10.9.0.1 >/dev/null 2>&1 && pass "p1 still passing traffic" || fail "p1 broke when p2 was added"
HS1_AFTER=$(p1_hs)
if [ "$HS1_AFTER" = "$HS1_BEFORE" ]; then
    pass "p1 session survived the commit (handshake timestamp unchanged)"
else
    fail "p1 handshake changed across a peer-add commit: '$HS1_BEFORE' -> '$HS1_AFTER' (device rebuilt?)"
fi

section "Endpoint change converges"
expect_ok "set p2 endpoint to 51823" rc "$SOCK" set interfaces wg0 wireguard peer p2 endpoint 192.0.2.2:51823
expect_ok "commit the endpoint move" rc "$SOCK" commit -comment move-p2
innns $T-p wg set wgk2 listen-port 51823
expect_eventually "p2 converges on the new endpoint" 15 \
    innns $T-p ping -c1 -W1 -I 10.9.0.3 10.9.0.1

section "Delete p2: exactly its traffic stops"
expect_ok "delete peer p2" rc "$SOCK" delete interfaces wg0 wireguard peer p2
expect_ok "commit the removal" rc "$SOCK" commit -comment del-p2
expect_eventually "p2 traffic stops" 15 \
    sh -c "! ip netns exec $T-p ping -c1 -W1 -I 10.9.0.3 10.9.0.1 >/dev/null 2>&1"
innns $T-p ping -c1 -W2 -I 10.9.0.2 10.9.0.1 >/dev/null 2>&1 && pass "p1 unaffected by p2 removal" || fail "p1 broke when p2 was removed"

section "Rollback restores the peer set"
expect_ok "rollback 2 (to add-p2)" rc "$SOCK" rollback 2
expect_ok "commit the rollback" rc "$SOCK" commit -comment rollback-p2
# The kernel peer's orphaned session backs off; force a fresh handshake.
innns $T-p ip link del wgk2
kpeer wgk2 "$P2_PRIV" 51822 10.9.0.3
expect_eventually "p2 works again after rollback" 20 \
    innns $T-p ping -c1 -W1 -I 10.9.0.3 10.9.0.1

section "Daemon restart resumes from the committed config"
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"
start_teraplane "$RUNDIR/wg.conf" "$SOCK" "$STATE" || { fail "teraplane restart"; finish; exit 1; }
innns $T-p ip link del wgk1
kpeer wgk1 "$P1_PRIV" 51821 10.9.0.2
expect_eventually "p1 works after the daemon restart" 20 \
    innns $T-p ping -c1 -W1 -I 10.9.0.2 10.9.0.1

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
