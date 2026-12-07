#!/usr/bin/env bash
# 359 — credential mistakes must not brick the router AND must be visible where
# an operator looks. A group/world-readable auth key and a missing key file
# each mean the node cannot start; the daemon still boots, forwarding still
# works, and `show tailscale` names the failed interface WITH the reason (a
# node that failed to start used to vanish from the output entirely, which
# read as "not configured"). No tailnet, no internet.
source "$(dirname "$0")/../lib/common.sh"
T=e359
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd ${T}h
vlink ${T}i ${T}h ${T}p
innns ${T}h ip addr add 10.59.0.2/24 dev ${T}p
KEY="$RUNDIR/$T.authkey"; echo "tskey-auth-not-a-real-key" >"$KEY"

mkconf() { cat >"$RUNDIR/$T.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.59.0.1/24; }
    ts0 { driver tailscale; tailscale { hostname $T; login-server http://127.0.0.1:1; ephemeral; auth-key-file $1; } }
}
routing { table main { } }
EOF
}

section "a group-readable auth key: refused, visible, not fatal"
chmod 0640 "$KEY"
mkconf "$KEY"
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "daemon must boot even when the node cannot"; finish; exit 1; }
pass "daemon boots with a rejected credential"
expect_ping "forwarding is unaffected" ${T}h 10.59.0.1
expect_show "the failed interface still appears" "$SOCK" "ts0" -- show tailscale
expect_show "with the refusal reason" "$SOCK" "readable by group|chmod" -- show tailscale
if grep -qiE "readable by group|world-readable" "$LASTLOG"; then pass "log names the permission problem"; else fail "log missing the reason"; fi
# A node that does not start at boot is in the degraded list, as one that a
# commit fails to start is: `status` must not show a healthy router.
expect_show "status reports the node that did not start at boot" "$SOCK" "DEGRADED.*boot: a tailscale node did not start.*ts0" -- status
kill "${_PIDS[-1]}" 2>/dev/null; wait "${_PIDS[-1]}" 2>/dev/null; rm -f "$SOCK"

section "a missing key file: same contract"
mkconf "$RUNDIR/does-not-exist.authkey"
start_teraplane "$RUNDIR/$T.conf" "$SOCK" || { fail "daemon must boot with a missing key file"; finish; exit 1; }
pass "daemon boots with a missing key file"
expect_show "the failed interface appears with the reason" "$SOCK" "no such file|does-not-exist" -- show tailscale
expect_show "status reports the node that did not start at boot" "$SOCK" "DEGRADED.*boot: a tailscale node did not start.*ts0" -- status
finish
