#!/usr/bin/env bash
# 325 - re-advertising an eBGP route to an iBGP peer must PRESERVE the original
# next-hop (not rewrite it to self), per default iBGP behavior. This is the mirror of
# the eBGP next-hop-self fix: for iBGP the next-hop is left unchanged, and the iBGP
# peer resolves it recursively. teraplane learns 203.0.113.0/24 from eBGP peer-A (next-hop
# 10.0.0.10) and re-advertises to iBGP peer-D; peer-D must receive next-hop 10.0.0.10
# (the original), NOT teraplane's address. A wrong next-hop-self here would be a bug.
#
#   peer-A 10.0.0.10 (eBGP AS 65011, originates 203.0.113.0/24) --e325i 10.0.0.1  teraplane
#   peer-D 10.0.1.10 (iBGP AS 65001, receiver)                  --e325j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e325
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-d; vlink ${T}j $T-d eth0
innns $T-d ip addr add 10.0.1.10/24 dev eth0
innns $T-d ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import accept-all; }                     # eBGP source
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; export accept-all; }  # iBGP receiver
    }
}
EOF

cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
cat >"$RUNDIR/bird-d.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol bgp teraplane { local as 65001; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-d ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-d bird -f -c "$RUNDIR/bird-d.conf" -s "$RUNDIR/bird-d.ctl" >"$RUNDIR/bird-d.log" 2>&1 & _PIDS+=($!)
D() { innns $T-d birdc -s "$RUNDIR/bird-d.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED (1 eBGP + 1 iBGP)" || { fail "sessions not up"; finish; exit 1; }

section "iBGP peer-D receives the route with the ORIGINAL next-hop (10.0.0.10), not self"
ok=""; for i in $(seq 1 40); do D show route 203.0.113.0/24 2>/dev/null | grep -qE "203\.0\.113" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer-D received 203.0.113.0/24" || { fail "peer-D did not receive it"; D show route|sed 's/^/  D: /'; }
nh="$(D show route 203.0.113.0/24 all 2>/dev/null | grep -i next_hop)"; info "peer-D next_hop:$nh"
if echo "$nh" | grep -qE "10\.0\.0\.10"; then pass "next-hop preserved as 10.0.0.10 (iBGP next-hop-unchanged)"; else
  if echo "$nh" | grep -qE "10\.0\.1\.1"; then fail "next-hop rewritten to self (10.0.1.1) on iBGP -- should be preserved"; else fail "unexpected next-hop: $nh"; fi
fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
