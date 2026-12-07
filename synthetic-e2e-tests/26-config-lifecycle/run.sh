#!/usr/bin/env bash
# 26 — configuration lifecycle over the live daemon: candidate vs active, set /
# delete path edits, show diff, commit (with a comment), the commit history, and
# rollback. Plus: an invalid candidate is rejected at commit and leaves the active
# config untouched. Uses dummy netdevs (no traffic needed) and a real state dir so
# the rollback ring is available.
source "$(dirname "$0")/../lib/common.sh"
T=e26
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start with a base config"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
expect_noshow "active config has no 10.5.0.0/24 route yet" "$SOCK" "10.5.0.0/24" -- show config

section "set stages into the CANDIDATE only (active unchanged until commit)"
expect_ok    "set a new route in the candidate" rc "$SOCK" set routing table main route 10.5.0.0/24 next-hop 10.1.0.2
expect_show  "show candidate contains the new route"       "$SOCK" "10.5.0.0/24" -- show candidate
expect_noshow "show config (active) still lacks it"        "$SOCK" "10.5.0.0/24" -- show config
expect_show  "show diff shows the pending addition"        "$SOCK" "10.5.0.0/24" -- show diff

section "commit applies the candidate"
expect_ok   "commit with a comment" rc "$SOCK" commit -comment add-route-26
expect_show "active config now has the route"       "$SOCK" "10.5.0.0/24" -- show config
expect_show "the route resolves in the FIB"         "$SOCK" "10.5.0.0/24|10.1.0.2" -- show route 10.5.0.1
expect_show "show commits records the commit"       "$SOCK" "add-route-26|10.5.0.0" -- show commits

section "delete + commit removes it"
expect_ok    "delete the route in the candidate" rc "$SOCK" delete routing table main route 10.5.0.0/24
expect_ok    "commit the deletion" rc "$SOCK" commit -comment del-route-26
expect_noshow "active config no longer has the route" "$SOCK" "10.5.0.0/24" -- show config

section "rollback restores a previous committed state"
# rollback loads a prior commit into the candidate (Junos semantics: then commit)
expect_ok   "rollback to the state that still had the route" rc "$SOCK" rollback 1
expect_ok   "commit the rollback" rc "$SOCK" commit -comment rollback-26
expect_show "the route is back after rollback" "$SOCK" "10.5.0.0/24" -- show config

section "an invalid candidate is rejected at commit; active is untouched"
rc "$SOCK" set routing table main route 2001:db8:9::/64 next-hop 10.9.9.9 >/dev/null 2>&1
expect_fail "commit of a v6-route-with-v4-next-hop is rejected" rc "$SOCK" commit -comment bad-26
rc "$SOCK" discard >/dev/null 2>&1
expect_noshow "the bad v6 route never entered the active config" "$SOCK" "2001:db8:9" -- show config
expect_show   "the good route is still present (active untouched)" "$SOCK" "10.5.0.0/24" -- show config
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
