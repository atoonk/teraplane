#!/usr/bin/env bash
# 356: LIVE tailnet registration smoke test for `driver tailscale`. Gated: it
# needs a real Tailscale auth key (TS_AUTHKEY_FILE, default /tmp/ts-test/authkey)
# and internet reachability, so it SKIPs in almost every environment. The
# self-contained regression net for the tailscale integration is the local
# control-server e2e (test/tailscale/run-e2e.sh); THIS scenario only proves the
# one thing that cannot be proven locally: registration against Tailscale's
# real coordination servers (real DERP map, real key handling).
#
# Asserts: the node registers, comes online, learns a 100.64/10 CGNAT address,
# and reports its advertised routes. Forwarding through a real peer is out of
# scope here: it needs a second tailnet device plus admin-console route
# approval, neither of which a single-box scenario can automate.
#
# The node is EPHEMERAL: it deregisters shortly after the daemon exits, so
# repeated runs do not litter the tailnet. The key never enters the repo or the
# config text (auth-key-file points at the file outside the repo).
source "$(dirname "$0")/../lib/common.sh"

KEYFILE="${TS_AUTHKEY_FILE:-/tmp/ts-test/authkey}"
if [ ! -r "$KEYFILE" ]; then
	echo "SKIP: no tailscale auth key at $KEYFILE (set TS_AUTHKEY_FILE to run the live-tailnet smoke test)"
	exit $E2E_SKIP
fi
if ! curl -s -m 5 -o /dev/null https://login.tailscale.com/; then
	echo "SKIP: login.tailscale.com unreachable (the live-tailnet smoke test needs internet)"
	exit $E2E_SKIP
fi
chmod 600 "$KEYFILE" 2>/dev/null || true # readAuthKeyFile refuses world-readable keys

T=e356
SOCK="$RUNDIR/$T.sock"

section "Topology: one LAN namespace behind a tailscale subnet router"
nsadd $T-a
vlink ${T}a $T-a eth0
innns $T-a ip addr add 10.56.0.2/24 dev eth0
innns $T-a ip route add default via 10.56.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.56.0.1/24; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname teraplane-e2e-356;
            ephemeral;
            auth-key-file $KEYFILE;
            advertise-routes [ 10.56.0.0/24 ];
        }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "The node registers and comes online (live tailnet)"
# NOTE: no `... | grep -q` anywhere in this scenario. Under pipefail a -q
# grep that matches early closes the pipe while the writer (teractl, or
# even echo: the peer table on a busy tailnet is tens of KB) is still
# writing, and the resulting EPIPE fails the whole pipeline despite the
# match. Capture once, match with [[ == *substring* ]].
online=0
for _ in $(seq 60); do
	J="$(rc "$SOCK" show tailscale -json)"
	if [[ "$J" == *'"online": true'* ]]; then online=1; break; fi
	sleep 1
done
if [ "$online" = 1 ]; then pass "node registered and online"; else
	fail "node never came online (log: $LASTLOG)"
	rc "$SOCK" show tailscale || true
	finish; exit 1
fi

section "The tailnet assigned a CGNAT address and the advertisement is up"
JSON="$(rc "$SOCK" show tailscale -json)"
# addresses render as an indented JSON list, so match the element itself
if [[ "$JSON" == *'"100.'* ]]; then
	pass "learned a 100.64/10 tailnet address"
else
	fail "no 100.x address in: ${JSON:0:400}"
fi
if [[ "$JSON" == *'10.56.0.0/24'* ]]; then
	pass "advertised route 10.56.0.0/24 reported"
else
	fail "advertised route missing from state"
fi
if [[ "$JSON" == *'"transport": "kernel"'* ]]; then
	pass "outer transport reported (kernel)"
else
	fail "transport field missing"
fi

section "Human-readable output renders"
# Pure shell matching: under pipefail even `echo "$TEXT" | head -1` fails
# when the peer table is large (head exits first, echo dies on SIGPIPE).
TEXT="$(rc "$SOCK" show tailscale)"
FIRSTLINE="${TEXT%%$'\n'*}"
if [[ "$FIRSTLINE" == *online* ]]; then
	pass "show tailscale text output"
else
	fail "show tailscale text output: $FIRSTLINE"
fi

finish
