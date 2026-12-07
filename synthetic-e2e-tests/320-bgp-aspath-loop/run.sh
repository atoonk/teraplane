#!/usr/bin/env bash
# 320 - AS-path loop prevention. A peer sends teraplane a route whose AS-path already
# contains teraplane's own AS (65001). teraplane must REJECT it (RFC 4271 loop detection) --
# accepting it would create a routing loop. A clean route from the same peer is
# accepted, proving the session is fine and only the looped one is dropped.
#
#   peer 10.0.0.10 (AS 65011): 203.0.113.0/24 (clean), 198.51.100.0/24 (AS-path contains 65001)
#     --e320i 10.0.0.1  teraplane (local-as 65001)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e320
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-1; vlink ${T}i $T-1 eth0
innns $T-1 ip addr add 10.0.0.10/24 dev eth0
innns $T-1 ip route add default via 10.0.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
 local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import accept-all; }
    }
}
EOF

# 198.51.100.0/24 gets 65001 (teraplane's own AS) injected into its path -> teraplane must loop-reject it.
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane {
    local as 65011; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter {
        if source != RTS_STATIC then reject;
        if net = 198.51.100.0/24 then bgp_path.prepend(65001);
        accept;
    }; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-1 bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }

section "the clean route is accepted; the one looping through our own AS is rejected"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 accepted (no loop)" || { fail "clean route missing"; rib|grep bgp|sed 's/^/  /'; }
sleep 1
if rib | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp"; then fail "198.51.100.0/24 accepted despite our AS 65001 in its path (loop not detected)"; else pass "198.51.100.0/24 rejected (AS-path loop through 65001 detected)"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
