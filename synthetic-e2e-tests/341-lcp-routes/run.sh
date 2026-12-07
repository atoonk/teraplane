#!/usr/bin/env bash
# 341 - Linux Control Plane, Phase 2 (netlink route + neighbor import). A route
# installed in Linux on a linux-cp interface (as FRR/BIRD would) is carried into
# Teraplane's RIB by the netlink listener, resolved via a neighbor the daemon
# learned on the TAP, and used to forward transit traffic. Static vs dynamic
# (proto) routes land under different sources (distances). Withdrawal clears them.
#
#   hB 10.1.0.2 --- e341b (plain, 10.1.0.1) [ Teraplane ] e341a (linux-cp, 10.0.0.1) --- hA 10.0.0.2
#   root-ns kernel installs `203.0.113.0/24 via 10.0.0.2` on TAP lcp-e341a
source "$(dirname "$0")/../lib/common.sh"
T=e341
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology: a plain source side + a linux-cp next-hop side"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.1.0.2/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
# hA answers for the forwarded destination too, and has a route back to hB's subnet.
innns $T-a ip addr add 203.0.113.5/32 dev eth0
innns $T-a ip route add 10.1.0.0/24 via 10.0.0.1
ip link set ${T}a arp off 2>/dev/null   # lab: keep the root-ns kernel off the dataplane veth's ARP

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "resolve the next-hop (daemon-style ARP on the TAP) then import routes"
# Ping 10.0.0.2 from the root ns via the TAP so Linux resolves its MAC on lcp-e341a;
# the netlink neigh listener carries that MAC into the dataplane.
ping -c 2 -W 2 -I "$TAPA" 10.0.0.2 >/dev/null 2>&1
# Install routes as a routing daemon would: one "static", one "dynamic" (proto bgp).
ip route add 203.0.113.0/24 via 10.0.0.2 proto static 2>/dev/null
ip route add 198.51.100.0/24 via 10.0.0.2 proto bgp 2>/dev/null

section "the routes are imported into the RIB with the right source"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24" && rib | grep -qE "^198\.51\.100\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "both Linux routes imported into the RIB" || { fail "routes not imported"; rib|sed 's/^/  /'; }
rib | grep -E "^203\.0\.113\.0/24" | grep -qE "lcp-static" && pass "static route -> source lcp-static (distance 5)" || { fail "static source wrong"; rib|grep -E '203\.0\.113'|sed 's/^/  /'; }
rib | grep -E "^198\.51\.100\.0/24" | grep -qE "lcp\b" && pass "proto-bgp route -> source lcp (distance 20)" || { fail "dynamic source wrong"; rib|grep -E '198\.51\.100'|sed 's/^/  /'; }
rib | grep -E "^203\.0\.113\.0/24" | grep -qE "10\.0\.0\.2" && pass "next-hop 10.0.0.2 carried through" || fail "next-hop missing"

section "transit forwards over the imported route (neighbor synced from Linux)"
rc "$SOCK" traffic capture -i ${T}a -o "$RUNDIR/cap.pcap" -proto icmp -maxwait 6s >/dev/null 2>&1 &
sleep 0.5
innns $T-b ping -c 3 -W 2 203.0.113.5 >"$RUNDIR/fwd.out" 2>&1
if grep -qE " 0% packet loss| [123] received" "$RUNDIR/fwd.out"; then pass "hB reached 203.0.113.5 through the LCP-imported route"; else fail "transit forwarding failed"; sed 's/^/  /' "$RUNDIR/fwd.out"; echo "  -- routes --"; rc "$SOCK" show routes 2>/dev/null|grep -E '203\.0\.113'|sed 's/^/  /'; echo "  -- neighbors --"; rc "$SOCK" show neighbors 2>/dev/null|grep -E '10\.0\.0\.2'|sed 's/^/  /'; fi

section "show linux-cp reflects the pair + imported counts"
lcp() { rc "$SOCK" show linux-cp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
lcp | grep -qE "^${T}a[[:space:]]+lcp-${T}a[[:space:]]+main[[:space:]]+up" && pass "show linux-cp lists the ${T}a <-> lcp-${T}a mirror (up)" || { fail "pair missing from show linux-cp"; lcp|sed 's/^/  /'; }
# ROUTES column (5th field) must be >= 2 (both imported routes); NEIGHBORS (6th) >= 1.
read -r rn nn < <(lcp | awk -v i="${T}a" '$1==i {print $5, $6}')
[ "${rn:-0}" -ge 2 ] && pass "show linux-cp counts the imported routes ($rn)" || { fail "route count wrong: $rn"; lcp|sed 's/^/  /'; }
[ "${nn:-0}" -ge 1 ] && pass "show linux-cp counts the imported neighbor(s) ($nn)" || { fail "neighbor count wrong: $nn"; lcp|sed 's/^/  /'; }

section "withdrawal clears the route"
ip route del 203.0.113.0/24 via 10.0.0.2 2>/dev/null
gone=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24" || { gone=1; break; }; sleep 0.25; done
[ -n "$gone" ] && pass "route withdrawn from the RIB after ip route del" || { fail "route lingered after withdrawal"; rib|grep -E '203\.0\.113'|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
# cleanup the leftover Linux routes
ip route del 198.51.100.0/24 via 10.0.0.2 2>/dev/null
finish
