#!/usr/bin/env bash
# 30 — hardening capstone, two parts:
#   A) Robustness: a battery of malformed / hostile frames (truncated headers, bad
#      IHL/length, 0-payload ICMPv6, non-first frag claiming TCP, ND option overrun,
#      bogus ethertype, short ARP/VLAN) must NEVER panic the daemon; it drops each
#      and keeps forwarding.
#   B) Dynamic routes via the RIB agent API: an external source injects ephemeral
#      routes that compete by administrative distance, resolve recursively (a
#      non-on-link next-hop, which static config forbids), and are withdrawn when a
#      TTL lease lapses.
#
#   hostA 10.0.0.10 ─ e30a teraplane e30b ─ hostB 10.1.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e30
SOCK="$RUNDIR/$T.sock"
DIR="$(cd "$(dirname "$0")" && pwd)"

section "Topology"
nsadd $T-ha; nsadd $T-hb
vlink ${T}a $T-ha eth0; vlink ${T}b $T-hb eth0
innns $T-ha ip addr add 10.0.0.10/24 dev eth0
innns $T-ha ip -6 addr add 2001:db8:0::10/64 dev eth0 nodad
innns $T-ha ip route add default via 10.0.0.1
innns $T-ha ip -6 route add default via 2001:db8:0::1
innns $T-hb ip addr add 10.1.0.10/24 dev eth0; innns $T-hb ip route add default via 10.1.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:0::1/64; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { route 10.8.0.0/24 { next-hop 10.1.0.10; } } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-ha "" 10.1.0.10 >/dev/null 2>&1   # confirm baseline forwarding + warm ARP

section "A. A battery of hostile frames must not crash the daemon"
expect_ping "baseline: hostA -> hostB works before the attack" $T-ha 10.1.0.10
for round in 1 2 3; do
	innns $T-ha python3 "$DIR/hostile.py" eth0 10.0.0.1 10.1.0.10 2001:db8:1::99 >/dev/null 2>&1
done
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "the daemon PANICKED on hostile input"; else pass "no panic after the hostile battery (panics counter is 0)"; fi
expect_ping "forwarding still works after the attack" $T-ha 10.1.0.10
expect_show "the daemon counted drops (hostile frames were dropped, not forwarded)" "$SOCK" "drop" -- show counters

section "B. RIB agent: an external source injects an ephemeral route"
expect_ok   "register a route source (distance 20)" rc "$SOCK" rib register bgp -distance 20
expect_ok   "inject a route via the agent" rc "$SOCK" rib add bgp 10.9.0.0/24 10.1.0.10
expect_show "the injected route is active in the FIB"     "$SOCK" "10.9.0.0/24|10.1.0.10" -- show route 10.9.0.1
expect_show "show rib attributes it to the bgp source / distance 20" "$SOCK" "bgp|20|10.9.0.0" -- show rib
expect_show "rib sources lists the agent"                 "$SOCK" "bgp" -- rib sources

section "administrative distance: a static route (dist 1) beats the agent (dist 20)"
rc "$SOCK" rib add bgp 10.8.0.0/24 10.0.0.10 >/dev/null 2>&1   # compete with the config's static
expect_show "the selected route is the low-distance static (via 10.1.0.10)" "$SOCK" "selected: static.*10.1.0.10" -- show route 10.8.0.1
expect_show "the agent's route is explicitly shadowed by the lower distance"  "$SOCK" "shadowed by static|distance 1 < 20" -- show route 10.8.0.1

section "recursive next-hop (only the RIB allows a non-on-link next-hop)"
rc "$SOCK" rib add bgp 10.20.0.0/24 10.9.0.5 >/dev/null 2>&1   # 10.9.0.5 is covered by 10.9.0.0/24
expect_show "10.20.0.1 resolves recursively through the covering route" "$SOCK" "recursive|10.9.0.0/24|10.1.0.10" -- show route 10.20.0.1

section "TTL lease: routes are withdrawn when the source's lease lapses"
rc "$SOCK" rib register temp -ttl 2s >/dev/null 2>&1
rc "$SOCK" rib add temp 10.30.0.0/24 10.1.0.10 >/dev/null 2>&1
expect_show "the leased route is initially present" "$SOCK" "10.30.0.0/24|10.1.0.10" -- show route 10.30.0.1
info "waiting for the 2s lease to lapse ..."
sleep 4
expect_noshow "the leased route was withdrawn after the lease lapsed" "$SOCK" "10.30.0.0/24|via 10.1.0.10" -- show route 10.30.0.1

section "explicit withdraw + flush"
expect_ok    "withdraw one route" rc "$SOCK" rib del bgp 10.9.0.0/24
expect_noshow "the withdrawn route is gone" "$SOCK" "10.9.0.0/24" -- show route 10.9.0.1
expect_ok    "flush the source" rc "$SOCK" rib flush bgp
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero throughout"; fi

finish
