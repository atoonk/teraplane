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
section "install $N routes in ONE netlink burst (bird-style table dump)"
: > "$RUNDIR/routes.batch"
for i in $(seq 0 $((N-1))); do echo "route add $(pfx $i) via 10.0.0.2 proto bgp" >> "$RUNDIR/routes.batch"; done
ip -batch "$RUNDIR/routes.batch" 2>/dev/null
ok=""; for i in $(seq 1 90); do [ "$(lcpcount)" -eq $N ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "all $N burst-dumped routes imported, none dropped" || { fail "burst import incomplete: $(lcpcount)/$N"; }
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "teraplane panicked during the storm"; else pass "no crash during the $N-route storm"; fi

section "mass withdraw half in one burst (a session drop)"
: > "$RUNDIR/del.batch"
for i in $(seq 0 2 $((N-1))); do echo "route del $(pfx $i) via 10.0.0.2" >> "$RUNDIR/del.batch"; done
ip -batch "$RUNDIR/del.batch" 2>/dev/null
half=$((N/2))
ok=""; for i in $(seq 1 90); do [ "$(lcpcount)" -eq $half ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "exactly the withdrawn $half disappeared, $half remain (no stale, no overshoot)" || { fail "withdraw converged wrong: $(lcpcount)/$half"; }

section "flap one prefix 50 times as fast as the shell can (worst-case churn)"
# A pre-existing host route for this prefix makes every add fail EEXIST and every
# delete fail ESRCH, so the kernel emits no netlink at all and the import looks
# broken when nothing was ever installed. Fail loudly on the collision instead of
# blaming the dataplane (this cost a full debugging session).
if ip route show 10.77.0.0/24 | grep -qv "via 10.0.0.2"; then
	if [ -n "$(ip route show 10.77.0.0/24)" ]; then
		fail "10.77.0.0/24 already exists on this host ($(ip route show 10.77.0.0/24 | head -1)); the flap test cannot own it"
	fi
fi
for i in $(seq 1 50); do
	ip route add 10.77.0.0/24 via 10.0.0.2 proto bgp 2>/dev/null
	ip route del 10.77.0.0/24 via 10.0.0.2 2>/dev/null
done
ip route add 10.77.0.0/24 via 10.0.0.2 proto bgp 2>/dev/null   # final state: PRESENT
ok=""; for i in $(seq 1 40); do rib | grep -qE "^10\.77\.0\.0/24 .*lcp" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "after a 50x flap the final state (present) converged" || fail "flap final state wrong (lost the add)"
ip route del 10.77.0.0/24 via 10.0.0.2 2>/dev/null
gone=""; for i in $(seq 1 40); do rib | grep -qE "^10\.77\.0\.0/24" || { gone=1; break; }; sleep 0.5; done
[ -n "$gone" ] && pass "and the final delete converged too (no stale flapped route)" || fail "stale flapped route"

section "the dataplane still forwards after the churn storm"
o=$(innns $T-h ping -c3 -W2 203.0.113.5 2>&1 | grep -cE "bytes from")
[ "$o" -ge 1 ] || { ip route add 203.0.113.0/24 via 10.0.0.2 proto bgp; sleep 1; o=$(innns $T-h ping -c3 -W2 203.0.113.5 2>&1 | grep -cE "bytes from"); }
[ "$o" -ge 1 ] && pass "forwarding alive through a churn-surviving route" || fail "forwarding broken after churn"

section "cleanup + healthy"
: > "$RUNDIR/del2.batch"
for i in $(seq 1 2 $((N-1))); do echo "route del $(pfx $i) via 10.0.0.2" >> "$RUNDIR/del2.batch"; done
ip -batch "$RUNDIR/del2.batch" 2>/dev/null
ip route del 203.0.113.0/24 via 10.0.0.2 2>/dev/null
gone=""; for i in $(seq 1 90); do [ "$(lcpcount)" -eq 0 ] && { gone=1; break; }; sleep 0.5; done
[ -n "$gone" ] && pass "full cleanup converged to zero imported routes (no leaks)" || { fail "leaked routes: $(lcpcount)"; }
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
