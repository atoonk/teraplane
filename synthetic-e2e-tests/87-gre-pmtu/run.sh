#!/usr/bin/env bash
# 87 — PMTUD through a GRE tunnel. The tunnel's effective MTU is the underlay MTU minus
# the GRE+IP encap overhead (~24 bytes). A DF inner packet too big to encapsulate must
# draw an ICMP Frag Needed back to the INNER sender advertising the TUNNEL MTU (~1476 for
# a 1500 underlay), not the raw interface MTU. Scenario 09 covered interface-MTU PMTUD;
# this is the tunnel-overhead case.
#
#   hostA 10.0.0.10 ─ e87a teraplane (gre0) ═══ GRE over 192.168.100.0/24 ═══ (kernel gre1) L inner 10.1.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e87
SOCK="$RUNDIR/$T.sock"

section "Topology (teraplane GRE tunnel to a kernel GRE peer, 1500 underlay)"
nsadd $T-ha; nsadd $T-l
vlink ${T}a $T-ha eth0; vlink ${T}u $T-l eth0
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-l ip addr add 192.168.100.2/24 dev eth0
innns $T-l ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64 2>/dev/null
innns $T-l ip addr add 10.1.0.1/24 dev gre1; innns $T-l ip link set gre1 up
innns $T-l ip route add 10.0.0.0/24 dev gre1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
    gre0  { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 192.168.100.1 >/dev/null 2>&1

section "under-MTU traffic passes through the tunnel"
expect_ping "a small ping through the tunnel works" $T-ha 10.1.0.1

section "an oversize DF inner packet draws Frag Needed advertising the TUNNEL MTU"
CAP="$RUNDIR/pmtu.pcap"; capture $T-ha eth0 "icmp" "$CAP"
OUT=$(innns $T-ha ping -M do -s 1460 -c2 -i0.3 -W2 10.1.0.1 2>&1)
sleep 0.3; stop_capture
info "ping -M do -s1480: $(echo "$OUT" | grep -iE "frag|mtu|message too long" | head -1)"
echo "$OUT" | grep -qiE "frag needed|message too long|mtu ?= ?14[0-9][0-9]" && pass "ping -M do reports Frag Needed / reduced MTU" || fail "no PMTUD through the tunnel: $OUT"
# the advertised MTU is the tunnel MTU (~1476 = 1500 - 24), i.e. below 1500 and >= 1400
MTU=$(echo "$OUT" | grep -oiE "mtu ?= ?[0-9]+" | grep -oE "[0-9]+" | head -1)
[ -z "$MTU" ] && MTU=$(tcpdump -n -v -r "$CAP" 2>/dev/null | grep -oE "mtu [0-9]+" | grep -oE "[0-9]+" | head -1)
info "Frag Needed advertised mtu = ${MTU:-<none>}"
[ -n "$MTU" ] && [ "$MTU" -ge 1400 ] && [ "$MTU" -lt 1500 ] && pass "the advertised MTU ($MTU) reflects the tunnel overhead (<1500)" || fail "advertised MTU not the tunnel MTU: ${MTU:-none}"

section "the sender then succeeds at the reduced size (PMTUD converges)"
innns $T-ha ping -M do -s 1400 -c2 -i0.3 -W2 10.1.0.1 >/dev/null 2>&1 && pass "a 1400-byte DF ping fits the tunnel and succeeds" || fail "1400-byte ping failed"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
