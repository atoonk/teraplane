#!/usr/bin/env bash
# 361 — a router whose ONLY interface is the tunnel: no physical port at all.
# This is the idlePort path (worker 0 idles over a virtual port and parks on
# the tunnel wake descriptors). It used to panic at boot, and later to spin;
# both classes are asserted here: the daemon must boot, render state, commit,
# AND stay near-idle (a busy-spinning worker burns a full core doing nothing).
# No tailnet, no internet.
source "$(dirname "$0")/../lib/common.sh"
T=e361
SOCK="$RUNDIR/$T.sock"
KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-not-a-real-key" >"$KEY"; chmod 0600 "$KEY"

section "boot with ONLY a tailscale interface"
cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ts0 { driver tailscale; tailscale { hostname $T; login-server http://127.0.0.1:1; ephemeral; auth-key-file $KEY; advertise-routes [ 10.61.0.0/24 ]; } }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "tailscale-only config did not boot"; finish; exit 1; }
GPID="${_PIDS[-1]}"
pass "boots with no physical interface (the idlePort worker)"
expect_show "ts0 is rendered" "$SOCK" "ts0" -- show tailscale
expect_show "one worker exists" "$SOCK" "^0" -- show workers

section "the idle worker actually idles (spin regressions burn a core here)"
read -r _ _ _ _ _ _ _ _ _ _ _ _ _ U0 S0 _ < "/proc/$GPID/stat"
sleep 3
read -r _ _ _ _ _ _ _ _ _ _ _ _ _ U1 S1 _ < "/proc/$GPID/stat"
BUSY=$(( (U1-U0) + (S1-S0) ))   # clock ticks (100/s) over 3s; a spinning core = ~300
if [ "$BUSY" -lt 150 ]; then pass "near-idle: $BUSY ticks of CPU over 3 s (spin would be ~300+)"; else fail "worker is burning CPU while idle: $BUSY ticks in 3 s"; fi

section "commits still work with no physical port"
cat >"$RUNDIR/$T.conf2" <<EOF
system { hostname $T; }
interfaces {
    ts0 { driver tailscale; tailscale { hostname $T; login-server http://127.0.0.1:1; ephemeral; auth-key-file $KEY; advertise-routes [ 10.61.0.0/24 192.0.2.0/24 ]; } }
}
routing { table main { } }
EOF
rc "$SOCK" config load "$RUNDIR/$T.conf2" >/dev/null && rc "$SOCK" commit -comment "e361" >/dev/null || fail "commit failed"
expect_show "the soft change landed" "$SOCK" '192\.0\.2\.0/24' -- show tailscale
finish
