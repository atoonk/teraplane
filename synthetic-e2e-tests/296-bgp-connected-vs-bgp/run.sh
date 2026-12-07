#!/usr/bin/env bash
# 296 - a BGP peer cannot hijack one of the router's own CONNECTED subnets. teraplane has
# a connected subnet 203.0.113.0/24 (an interface address). An eBGP peer advertises
# the exact same 203.0.113.0/24. Connected (distance 0) must always win: the BGP
# candidate is shadowed and the FIB keeps forwarding the subnet locally. This is
# both a correctness and a security property (no remote peer can black-hole your
# local subnet).
#
#   eBGP peer 10.0.0.10 (AS 65010) --e296i 10.0.0.1  teraplane
#   local host 203.0.113.5         --e296j 203.0.113.1/24  (teraplane's own connected subnet)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e296
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip route add default via 10.0.0.1
nsadd $T-l; vlink ${T}j $T-l eth0        # a host ON teraplane's connected 203.0.113.0/24
innns $T-l ip addr add 203.0.113.5/24 dev eth0
innns $T-l ip route add default via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 203.0.113.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-l ping -c1 -W1 203.0.113.1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "session establishes + eBGP advertises the overlapping prefix"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "eBGP candidate for 203.0.113.0/24 received" || { fail "eBGP candidate not present"; rib|grep 203|sed 's/^/  /'; }

section "CONNECTED (dist 0) wins; the BGP candidate is shadowed"
rib | grep -E "^203\.0\.113\.0/24[[:space:]]+connected" | grep -q active && pass "connected 203.0.113.0/24 is active" || { fail "connected not active"; rib|grep 203|sed 's/^/  /'; }
rib | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]" | grep -q shadowed && pass "eBGP candidate is shadowed by connected" || { fail "eBGP not shadowed"; rib|grep 203|sed 's/^/  /'; }

section "DATA PLANE: the local subnet still forwards locally (not black-holed by BGP)"
expect_ping "teraplane -> 203.0.113.5 stays reachable (local subnet intact)" $T-p 203.0.113.5 || true
# the definitive check: a host on the connected subnet answers, i.e. it was NOT hijacked
expect_ping "peer 10.0.0.10 -> 203.0.113.5 forwards via the connected subnet" $T-p 203.0.113.5

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
