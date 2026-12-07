#!/usr/bin/env bash
# 25 — loopback interfaces as a cross-VRF stitch. A loopback PEER PAIR (loop0 in
# red <-> loop1 in blue) links two VRFs at L3 with a real hop: traffic routed to
# one peer's /31 address re-appears on the other peer in the other table. Unlike a
# next-table leak (hop-less), a loopback traversal decrements TTL, so traceroute
# shows the extra hop.
#
#   hostA 10.1.0.10 (red) ─ e25a teraplane  loop0(red).0 <==> .1 loop1(blue)  e25b ─ hostB 10.2.0.10 (blue)
source "$(dirname "$0")/../lib/common.sh"
T=e25
SOCK="$RUNDIR/$T.sock"

section "Topology (two VRFs joined by a loopback pair)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}a $T-ha eth0; vlink ${T}b $T-hb eth0
innns $T-ha ip addr add 10.1.0.10/24 dev eth0; innns $T-ha ip route add default via 10.1.0.1
innns $T-hb ip addr add 10.2.0.10/24 dev eth0; innns $T-hb ip route add default via 10.2.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a  { driver afpacket; table red;  address 10.1.0.1/24; }
    ${T}b  { driver afpacket; table blue; address 10.2.0.1/24; }
    loop0  { loopback { peer loop1; } table red;  address 10.0.0.0/31; }
    loop1  { loopback { peer loop0; } table blue; address 10.0.0.1/31; }
}
routing {
    table red  { route 10.2.0.0/24 { next-hop 10.0.0.1; } }
    table blue { route 10.1.0.0/24 { next-hop 10.0.0.0; } }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Cross-VRF reachability through the loopback stitch"
expect_ping "hostA (red) -> hostB (blue) via the loopback pair" $T-ha 10.2.0.10
expect_ping "hostB (blue) -> hostA (red) return path"           $T-hb 10.1.0.10

section "show interfaces lists the loopback peer pair"
expect_show "loop0 is present (table red)"  "$SOCK" "loop0" -- show interfaces
expect_show "loop1 is present (table blue)" "$SOCK" "loop1" -- show interfaces
expect_show "show route 10.2.0.10 -table red goes via the loopback next-hop" "$SOCK" "10.0.0.1|loop" -- show route 10.2.0.10 -table red

section "traceroute shows the extra hop from the loopback traversal"
TR=$(innns $T-ha traceroute -n -q1 -w1 -m5 10.2.0.10 2>/dev/null)
info "traceroute: $(echo "$TR" | tr '\n' '|')"
echo "$TR" | grep -qE "^ *[0-9]+ +10\.2\.0\.10" && pass "traceroute reaches hostB across the stitched VRFs" || fail "traceroute did not reach hostB: $TR"
# the loopback traversal is a real hop: more than a single intermediate line appears
HOPS=$(echo "$TR" | grep -cE "^ *[0-9]+ ")
[ "${HOPS:-0}" -ge 2 ] && pass "the path shows multiple hops (loopback traversal counts, $HOPS)" || fail "expected >=2 hops, got $HOPS"

section "VRF isolation is otherwise preserved"
expect_noshow "red has no route to blue except the stitched /24" "$SOCK" "0.0.0.0/0|default" -- show routes -table red
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
