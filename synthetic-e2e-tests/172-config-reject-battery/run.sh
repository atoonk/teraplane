#!/usr/bin/env bash
# 172 — a second battery of "the operator typed something wrong" configs, each of which teraplane must
# refuse to boot with (exit != 0 + a clear error), beyond the ones scenario 08 covers. These probe
# prefix-length limits, off-link next-hops, sub-1280 MTU on a v6 interface, VLAN id bounds, and
# dangling tunnel references. A valid config still boots at the end, proving the rejections are
# specific, not a blanket refusal.
source "$(dirname "$0")/../lib/common.sh"
T=e172
SOCK="$RUNDIR/$T.sock"

section "Topology (a dummy netdev so configs can reference a real interface)"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done

section "each malformed config is rejected"
cat >"$RUNDIR/p33.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 10.0.0.1/33; } }
routing { table main { } }
EOF
expect_reject_config "an IPv4 /33 prefix is rejected" "$RUNDIR/p33.conf" "prefix|mask|/33|invalid|address"

cat >"$RUNDIR/offlink.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 10.0.0.1/24; } }
routing { table main { route 10.20.0.0/24 { next-hop 192.168.99.9; } } }
EOF
expect_reject_config "an off-link static next-hop (on no connected subnet) is rejected" "$RUNDIR/offlink.conf" "on-link|next-hop|connected|resolve|reach"

cat >"$RUNDIR/mtu.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 2001:db8::1/64; mtu 500; } }
routing { table main { } }
EOF
expect_reject_config "an MTU below the IPv6 minimum (1280) on a v6 interface is rejected" "$RUNDIR/mtu.conf" "1280|mtu|minimum|floor|small"

cat >"$RUNDIR/vlan.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; vlan 0 { address 10.0.0.1/24; } } }
routing { table main { } }
EOF
expect_reject_config "a VLAN id of 0 is rejected" "$RUNDIR/vlan.conf" "vlan|invalid|range|id"

cat >"$RUNDIR/tun.conf" <<EOF
system { hostname $T; }
interfaces { ${T}a { driver afpacket; address 10.0.0.1/24; } }
routing { table main { route 10.20.0.0/24 { tunnel gre-nope; } } }
EOF
expect_reject_config "a route referencing an undefined tunnel is rejected" "$RUNDIR/tun.conf" "unknown|tunnel|gre-nope|undefined|no such"

section "a valid config still boots (the rejections are specific, not blanket)"
cat >"$RUNDIR/ok.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { route 10.20.0.0/24 { next-hop 10.1.0.9; } } }
EOF
start_teraplane "$RUNDIR/ok.conf" "$SOCK" || { fail "the valid config failed to boot"; finish; exit 1; }
pass "the valid config booted cleanly"
expect_show "the valid route is present" "$SOCK" "10.20.0.0/24" -- show routes
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
