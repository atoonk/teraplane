#!/usr/bin/env bash
# 360 — the tailscale node through the COMMIT lifecycle, with no tailnet at
# all: a soft change (advertisements) must apply without restarting the node,
# a hard change (port) must restart it, removing the block must stop it and
# empty `show tailscale`, and re-adding it must bring it back — while LAN
# forwarding never breaks. This drives reconcileTailscaleLocked's four
# branches through the real commit path (the Go e2e covers the dataplane
# survival; this covers the state machine).
source "$(dirname "$0")/../lib/common.sh"
T=e360
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd ${T}h
vlink ${T}i ${T}h ${T}p
innns ${T}h ip addr add 10.60.0.2/24 dev ${T}p
KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-not-a-real-key" >"$KEY"; chmod 0600 "$KEY"

mkconf() { local ts="$1"; cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.60.0.1/24; }
$ts
}
routing { table main { } }
EOF
}
TSBLOCK='    ts0 { driver tailscale; tailscale { hostname '$T'; login-server http://127.0.0.1:1; ephemeral; auth-key-file '$KEY';'
mkconf "$TSBLOCK advertise-routes [ 10.60.0.0/24 ]; } }"
start_teraplane "$RUNDIR/$T.conf" "$SOCK" "$RUNDIR/state" || { fail "boot"; finish; exit 1; }
pass "boots with ts0"
expect_show "one advertised route" "$SOCK" '10\.60\.0\.0/24' -- show tailscale

section "soft change: adding an advertised route must NOT restart the node"
mkconf "$TSBLOCK advertise-routes [ 10.60.0.0/24 192.0.2.0/24 ]; } }"
rc "$SOCK" config load "$RUNDIR/$T.conf" >/dev/null && rc "$SOCK" commit -comment "e360" >/dev/null || fail "commit failed"
expect_show "the new route shows as intent" "$SOCK" '192\.0\.2\.0/24' -- show tailscale
if grep -qE "tailscale: node stopping" "$LASTLOG"; then fail "soft change restarted the node"; else pass "soft change kept the node running"; fi
expect_ping "forwarding survives the soft commit" ${T}h 10.60.0.1

section "hard change: a new WireGuard port must restart the node"
mkconf "$TSBLOCK advertise-routes [ 10.60.0.0/24 192.0.2.0/24 ]; port 41999; } }"
rc "$SOCK" config load "$RUNDIR/$T.conf" >/dev/null && rc "$SOCK" commit -comment "e360" >/dev/null || fail "commit failed"
if grep -qE "tailscale: node stopping" "$LASTLOG"; then pass "hard change restarted the node"; else fail "hard change did not restart the node"; fi
expect_show "the node is back after the restart" "$SOCK" "ts0" -- show tailscale
expect_ping "forwarding survives the hard commit" ${T}h 10.60.0.1

section "removal: dropping the block stops the node and empties the view"
mkconf ""
rc "$SOCK" config load "$RUNDIR/$T.conf" >/dev/null && rc "$SOCK" commit -comment "e360" >/dev/null || fail "commit failed"
expect_show "show tailscale reports none configured" "$SOCK" "no tailscale interfaces" -- show tailscale
expect_ping "forwarding survives the removal" ${T}h 10.60.0.1

section "re-add: the node comes back on the next commit"
mkconf "$TSBLOCK advertise-routes [ 10.60.0.0/24 ]; } }"
rc "$SOCK" config load "$RUNDIR/$T.conf" >/dev/null && rc "$SOCK" commit -comment "e360" >/dev/null || fail "commit failed"
expect_show "ts0 is back" "$SOCK" "ts0" -- show tailscale
expect_ping "forwarding survives the re-add" ${T}h 10.60.0.1
finish
