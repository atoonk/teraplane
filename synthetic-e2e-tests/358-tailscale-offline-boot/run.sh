#!/usr/bin/env bash
# 358 — a tailscale interface whose control plane is unreachable must leave the
# router fully functional: the daemon boots, ordinary forwarding works, and
# `show tailscale` (text and JSON) reports the interface offline with its
# configured intent — never a bricked router, never a vanished interface.
# This is also the regression net for the CLI/JSON contract, which no
# always-running test asserted before. No tailnet, no internet.
source "$(dirname "$0")/../lib/common.sh"
T=e358
SOCK="$RUNDIR/$T.sock"

section "Topology: one LAN host behind the router; ts0 pointed at a dead login server"
nsadd ${T}h
vlink ${T}i ${T}h ${T}p
innns ${T}h ip addr add 10.58.0.2/24 dev ${T}p
innns ${T}h ip route add default via 10.58.0.1
KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-not-a-real-key" >"$KEY"; chmod 0600 "$KEY"

cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.58.0.1/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname $T-node;
            login-server http://127.0.0.1:1;
            ephemeral;
            auth-key-file $KEY;
            advertise-routes [ 10.58.0.0/24 ];
        }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "daemon did not boot with an unreachable control plane"; finish; exit 1; }
pass "daemon boots with the control plane unreachable"

section "the router still routes (the tunnel's absence is not contagious)"
expect_ping "LAN host reaches the router" ${T}h 10.58.0.1

section "show tailscale renders the offline interface honestly"
expect_show "the interface is listed" "$SOCK" "ts0" -- show tailscale
expect_show "state is offline" "$SOCK" "offline" -- show tailscale
expect_show "the advertised route is shown as intent" "$SOCK" "10.58.0.0/24" -- show tailscale
expect_show "interfaces list carries ts0 too" "$SOCK" "ts0" -- show interfaces

section "the JSON contract holds (a shape regression here ships silently otherwise)"
J=$(api "$SOCK" http://x/v1/state/tailscale)
JOUT=$(echo "$J" | python3 -c '
import json,sys
env=json.load(sys.stdin)
st=env["result"]["interfaces"]
assert isinstance(st,list) and len(st)==1, f"want one interface, got {st!r}"
s=st[0]
assert s["interface"]=="ts0", s
assert s["online"] is False, s
assert s.get("transport","kernel")=="kernel", s
assert s["advertiseRoutes"]==["10.58.0.0/24"], s
assert s.get("ephemeral") is True, s
assert "addresses" not in s or not s["addresses"], "no address can be learned offline"
print("json-ok")
')
if [ "$JOUT" = "json-ok" ]; then pass "JSON shape: interface/online/transport/advertiseRoutes/ephemeral"; else fail "JSON shape changed: $J"; fi
finish
