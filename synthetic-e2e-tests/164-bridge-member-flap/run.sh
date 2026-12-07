#!/usr/bin/env bash
# 164 — a bridge member going down does not disturb the rest of the domain. Deactivating one member
# port takes that station out of the L2 domain (it becomes unreachable and its learned MAC is gone),
# but every other member keeps switching to every other member. Re-activating the port restores it.
# Scenario 77 admin-downed a ROUTED port; this is the L2 analogue - a member of a bridge domain.
#
#   h1 10.0.0.10 / h2 10.0.0.11 / h3 10.0.0.12  ─ bridge-domain bd (e164a/e164b/e164c) teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e164
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology (a 3-member bridge domain)"
nsadd $T-h1; nsadd $T-h2; nsadd $T-h3
declare -A PORT
i=10; for ns in h1 h2 h3; do
	vlink ${T}$ns $T-$ns eth0; PORT[$ns]=${T}$ns
	innns $T-$ns ip addr add 10.0.0.$i/24 dev eth0
	i=$((i+1))
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}h1 { driver afpacket; bridge-domain bd; }
    ${T}h2 { driver afpacket; bridge-domain bd; }
    ${T}h3 { driver afpacket; bridge-domain bd; }
}
bridge-domains {
    bd {
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
for h in h1 h2 h3; do innns $T-$h ping -c1 -W1 10.0.0.10 >/dev/null 2>&1; done

section "baseline: full L2 mesh"
expect_ping "h1 -> h2" $T-h1 10.0.0.11
expect_ping "h1 -> h3" $T-h1 10.0.0.12
expect_ping "h2 -> h3" $T-h2 10.0.0.12

section "deactivate h2's member port: h2 leaves the domain"
rc "$SOCK" deactivate interfaces ${T}h2 >/dev/null 2>&1
rc "$SOCK" commit -comment "h2-down" >/dev/null 2>&1
expect_noping "h1 -> h2 fails (h2's port is down)" $T-h1 10.0.0.11
expect_noping "h3 -> h2 fails (h2's port is down)" $T-h3 10.0.0.11

section "...but the remaining members keep switching"
expect_ping "h1 -> h3 still works with h2 down" $T-h1 10.0.0.12
expect_ping "h3 -> h1 still works with h2 down" $T-h3 10.0.0.10

section "re-activate h2: it rejoins the domain"
rc "$SOCK" activate interfaces ${T}h2 >/dev/null 2>&1
rc "$SOCK" commit -comment "h2-up" >/dev/null 2>&1
innns $T-h2 ping -c1 -W1 10.0.0.10 >/dev/null 2>&1
expect_ping "h1 -> h2 works again" $T-h1 10.0.0.11
expect_ping "h2 -> h3 works again" $T-h2 10.0.0.12

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
