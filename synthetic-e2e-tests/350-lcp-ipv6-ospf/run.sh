#!/usr/bin/env bash
# 350 - IPv6 over the Linux Control Plane (OSPFv3). This is the v6 analog of 343 and
# the proof that the IPv6 punt works: our router runs BIRD OSPFv3 on a linux-cp TAP,
# forms an adjacency with an OSPFv3 peer, and the route it learns (with a link-local
# next-hop, as OSPFv3 always uses) is carried into Teraplane's v6 FIB via netlink and
# forwarded. This exercises three v6-specific paths at once:
#   - ND (ICMPv6 NS/NA to the solicited-node ff02::1:ffxx multicast) punted so Linux
#     builds the neighbor table Teraplane then imports,
#   - link-local multicast (OSPFv3 hellos to ff02::5) punted through the TAP -- the
#     ip6-input ff02::/16 hook, the v6 twin of the ip4-input 224.0.0.0/24 hook,
#   - a v6 route with a fe80:: next-hop imported + resolved via the imported neighbor.
#
#   OSPFv3 peer 2001:db8:a::2 (announces 2001:db8:203::/64) --e350a[linux-cp]-- Teraplane --e350b-- host 2001:db8:b::2
#                                                             (BIRD ospf v3 on lcp-e350a, root ns)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
T=e350
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology: an OSPFv3 peer on a linux-cp interface + a host on a plain one"
nsadd $T-p; vlink ${T}a $T-p eth0; innns $T-p ip addr add 2001:db8:a::2/64 dev eth0
innns $T-p ip addr add 2001:db8:203::5/128 dev eth0; innns $T-p ip -6 route add 2001:db8:b::/64 via 2001:db8:a::1
nsadd $T-h; vlink ${T}b $T-h eth0; innns $T-h ip addr add 2001:db8:b::2/64 dev eth0; innns $T-h ip -6 route add default via 2001:db8:b::1
# Keep the kernel from co-processing v6 on the dataplane (afpacket) side of each veth:
# only the TAP's Linux v6 stack and Teraplane should speak v6 on these links.
for v in ${T}a ${T}b; do sysctl -qw net.ipv6.conf.$v.disable_ipv6=1 2>/dev/null; done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 2001:db8:a::1/64; linux-cp on; }
    ${T}b { driver afpacket; address 2001:db8:b::1/64; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done

section "the OSPFv3 peer (BIRD) announces 2001:db8:203::/64"
cat >"$RUNDIR/bird-p.conf" <<EOF
router id 10.0.0.2;
protocol device { }
protocol static { ipv6; route 2001:db8:203::/64 blackhole; }
protocol ospf v3 ospf6 { ipv6 { import all; export where source = RTS_STATIC; }; area 0 { interface "eth0" { type broadcast; hello 2; dead 8; }; }; }
EOF
innns $T-p bird -f -c "$RUNDIR/bird-p.conf" -s "$RUNDIR/bird-p.ctl" >"$RUNDIR/bird-p.log" 2>&1 & _PIDS+=($!)

section "our router runs BIRD OSPFv3 on the linux-cp TAP (root ns)"
cat >"$RUNDIR/bird-us.conf" <<EOF
router id 10.0.0.1;
protocol device { }
protocol direct { ipv6; interface "$TAPA"; }
protocol kernel { ipv6 { import none; export filter { if source = RTS_DEVICE then reject; accept; }; }; }
protocol ospf v3 ospf6 { ipv6 { import all; export none; }; area 0 { interface "$TAPA" { type broadcast; hello 2; dead 8; }; }; }
EOF
bird -f -c "$RUNDIR/bird-us.conf" -s "$RUNDIR/bird-us.ctl" >"$RUNDIR/bird-us.log" 2>&1 & _PIDS+=($!)

section "the OSPFv3 adjacency forms and the route is learned (proto ospf/bird in the kernel FIB)"
ok=""; for i in $(seq 1 60); do ip -6 route show 2001:db8:203::/64 2>/dev/null | grep -qE "proto (ospf|bird)" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "OSPFv3 adjacency up, 2001:db8:203::/64 learned (ff02::5 hellos + ND punted through the TAP)" || { fail "OSPFv3 route not learned"; ip -6 route show 2001:db8:203::/64|sed 's/^/  /'; birdc -s "$RUNDIR/bird-us.ctl" show ospf neighbors 2>/dev/null|sed 's/^/  /'; finish; exit 1; }

section "the OSPFv3 route is imported into Teraplane's v6 RIB and forwards (fe80:: next-hop resolved)"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 40); do rib | grep -qiE "^2001:db8:203::/64" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "2001:db8:203::/64 imported into Teraplane (source lcp)" || { fail "route not imported"; rib|sed 's/^/  /'; }
innns $T-h ping -6 -c 3 -W 2 2001:db8:203::5 >"$RUNDIR/fwd.out" 2>&1
if grep -qE " 0% packet loss| [123] received" "$RUNDIR/fwd.out"; then pass "the host reached 2001:db8:203::5 through Teraplane over the OSPFv3-learned route"; else fail "v6 forwarding failed"; sed 's/^/  /' "$RUNDIR/fwd.out"; birdc -s "$RUNDIR/bird-us.ctl" show route 2>/dev/null|sed 's/^/  /'; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
