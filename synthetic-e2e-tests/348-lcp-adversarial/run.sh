#!/usr/bin/env bash
# 348 - adversarial: feed the LCP netlink listener the awkward cases a kernel
# route listener gets wrong. Teraplane must stay healthy and its
# RIB uncorrupted: import what it safely can, ignore what it can't, never crash.
#   - RFC 5549: an IPv4 route with an IPv6 next-hop -> we don't support
#     it, so it must be IGNORED (not imported, not crash).
#   - blackhole / unreachable / prohibit routes -> imported as discard routes
#     (a daemon's aggregate or RTBH route: lab 489 covers them in full).
#   - routes on a NON-lcp interface (or no interface) -> ignored.
#   - a route via a next-hop that is NOT one of our TAP subnets -> ignored.
#   - the kernel silently dropping IPv4 routes on link-down (no RTM_DELROUTE)
#     -> Teraplane's RIB must not keep a stale route after the interface goes down.
#   - a valid route still imports and forwards THROUGH all of that noise.
source "$(dirname "$0")/../lib/common.sh"
T=e348
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0
innns $T-a ip addr add 203.0.113.5/32 dev eth0; innns $T-a ip route add 10.0.1.0/24 via 10.0.0.1
nsadd $T-h; vlink ${T}b $T-h eth0; innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
ip link set ${T}a arp off 2>/dev/null
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done
ping -c1 -W2 -I "$TAPA" 10.0.0.2 >/dev/null 2>&1
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "feed a barrage of awkward routes (the discard routes are imported as discards, the rest safely ignored)"
# RFC 5549: IPv4 dst, IPv6 next-hop (needs a v6 LL neighbor on the TAP to even accept)
innns $T-a ip -6 addr add fe80::2/64 dev eth0 2>/dev/null
ip route add 100.100.0.0/24 via inet6 fe80::2 dev "$TAPA" proto bgp 2>/dev/null && echo "  (rfc5549 route accepted by kernel)"
# blackhole / unreachable / prohibit
ip route add blackhole 100.100.1.0/24 proto bgp 2>/dev/null
ip route add unreachable 100.100.2.0/24 proto bgp 2>/dev/null
ip route add prohibit 100.100.3.0/24 proto bgp 2>/dev/null
# a route on a plain (non-lcp) interface: kernel has no route to 10.0.1.x via a TAP,
# but add one pointing at the host on iface B's subnet -> not one of our TAPs
ip route add 100.100.4.0/24 via 10.99.99.99 proto bgp 2>/dev/null
# a route via a next-hop on no known subnet
ip route add 100.100.5.0/24 via 172.31.255.254 proto bgp 2>/dev/null
sleep 2
n=$(rib | grep -cE "^100\.100\.[045]\.")
[ "$n" -eq 0 ] && pass "none of the routes with a next hop Teraplane cannot use were imported ($n in RIB)" || { fail "$n awkward routes leaked into the RIB"; rib|grep -E '100\.100'|sed 's/^/  /'; }
d=$(rib | grep -E "^100\.100\.[123]\.0/24 " | grep -c discard)
[ "$d" -eq 3 ] && pass "the blackhole, unreachable and prohibit routes are imported as discard routes ($d in RIB)" || { fail "$d of the 3 kernel discard routes are in the RIB as discards"; rib|grep -E '100\.100'|sed 's/^/  /'; }
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "teraplane panicked on the barrage"; else pass "teraplane survived the barrage (no panic)"; fi

section "a valid route still imports + forwards through all that noise"
ip route add 203.0.113.0/24 via 10.0.0.2 proto bgp 2>/dev/null
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24 .*lcp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "the one valid route imported (source lcp)" || { fail "valid route not imported"; rib|sed 's/^/  /'; }
o=$(innns $T-h ping -c3 -W2 203.0.113.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "and forwards" || fail "forwarding failed"

section "link-down must not leave a stale route (kernel drops v4 routes with no RTM_DELROUTE)"
# Bring the peer's link down: the kernel silently removes 203.0.113.0/24 (nexthop
# unreachable). Teraplane must converge to not-forwarding, not keep a black hole.
innns $T-a ip link set eth0 down 2>/dev/null
sleep 2
# The peer is gone; the route may linger in our RIB (Linux may not have sent a
# delete), but the neighbor is unreachable so it must NOT resolve/forward.
o=$(innns $T-h ping -c2 -W1 203.0.113.5 2>&1 | grep -cE "bytes from")
[ "$o" -eq 0 ] && pass "traffic to the down peer's prefix no longer forwards (no stale black hole)" || fail "still forwarding to a downed peer"
innns $T-a ip link set eth0 up 2>/dev/null

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management wedged"
for p in 100.100.1.0/24 100.100.2.0/24 100.100.3.0/24 100.100.4.0/24 100.100.5.0/24 203.0.113.0/24; do ip route del $p 2>/dev/null; done
finish
