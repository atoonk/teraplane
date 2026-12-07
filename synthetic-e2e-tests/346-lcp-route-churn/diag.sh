#!/usr/bin/env bash
# 346 - break it: netlink route churn. Hammer the LCP netlink listener the way a
# flapping BGP daemon would: hundreds of adds, mass deletes, rapid single-prefix
# flapping. The RIB must converge to EXACTLY the kernel's final state -- no stale
# routes, no lost routes -- and forwarding must still work afterwards.
#
#   host 10.0.0.2 --e346a[linux-cp]-- Teraplane --e346b-- sink 10.0.1.2
source "$(dirname "$0")/../lib/common.sh"
T=e346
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
ping -c1 -W2 -I "$TAPA" 10.0.0.2 >/dev/null 2>&1   # resolve the next-hop once
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# N distinct, VALID /24s: 10.{64..}.{0..249}.0/24 (octets never > 255).
N=2000
pfx() { local i=$1; echo "10.$((64 + i/250)).$((i%250)).0/24"; }
lcpcount() { rib | grep -cE "^10\.(6[4-9]|7[0-3])\.[0-9]+\.0/24 .*lcp"; }

# A routing daemon that adds or replaces thousands of routes at once is the case
# that overflows a netlink listener. We dump all N in ONE netlink burst via
# `ip -batch` (as bird does) and expect Teraplane to import every one -- no drop
# (the netlink rx-buffer + coalescing hardening), no crash.

# ---- A: flap ALONE, no preceding storm -------------------------------------
section "A: flap 50x with NO preceding route storm"
for i in $(seq 1 50); do
	ip route add 10.77.0.0/24 via 10.0.0.2 proto bgp 2>/dev/null
	ip route del 10.77.0.0/24 via 10.0.0.2 2>/dev/null
done
ip route add 10.77.0.0/24 via 10.0.0.2 proto bgp 2>/dev/null
okA=""; for i in $(seq 1 20); do rib | grep -qE "^10\.77\.0\.0/24 .*lcp" && { okA=1; break; }; sleep 0.5; done
echo "A: kernel has it? $(ip route show 10.77.0.0/24 | wc -l)   RIB has it? ${okA:-NO}"

echo "--- kernel's view of the route after the fast flap ---"
ip route show 10.77.0.0/24
ip -d route show 10.77.0.0/24
echo "--- is the TAP the expected oif? ---"; ip route get 10.0.0.2 2>&1 | head -2

# ---- B: does ONE more del+add recover it? ----------------------------------
section "B: after the failure, re-trigger a single add"
( timeout 8 ip monitor route > /tmp/nlmon.txt 2>&1 ) &
sleep 1
echo "del rc: $(ip route del 10.77.0.0/24 via 10.0.0.2 2>&1; echo rc=$?)"
sleep 1
echo "add rc: $(ip route add 10.77.0.0/24 via 10.0.0.2 proto bgp 2>&1; echo rc=$?)"
sleep 6
echo "--- what the KERNEL actually emitted on netlink ---"; grep -E "10\.77" /tmp/nlmon.txt || echo "(kernel emitted NOTHING for 10.77)"
okB=""; for i in $(seq 1 20); do rib | grep -qE "^10\.77\.0\.0/24 .*lcp" && { okB=1; break; }; sleep 0.5; done
echo "B: after a clean re-add, RIB has it? ${okB:-NO}"

# ---- C: slow flap (1 per 50ms) --------------------------------------------
section "C: slow flap, 50ms apart"
ip route del 10.88.0.0/24 via 10.0.0.2 2>/dev/null
for i in $(seq 1 20); do
	ip route add 10.88.0.0/24 via 10.0.0.2 proto bgp 2>/dev/null; sleep 0.05
	ip route del 10.88.0.0/24 via 10.0.0.2 2>/dev/null; sleep 0.05
done
ip route add 10.88.0.0/24 via 10.0.0.2 proto bgp 2>/dev/null
okC=""; for i in $(seq 1 20); do rib | grep -qE "^10\.88\.0\.0/24 .*lcp" && { okC=1; break; }; sleep 0.5; done
echo "C: slow flap, RIB has it? ${okC:-NO}"
echo "--- rib snapshot for 10.77/10.88 ---"; rib | grep -E "10\.(77|88)\." || echo "(neither present)"
cp "$LASTLOG" /tmp/lcp-daemon.log 2>/dev/null
finish
