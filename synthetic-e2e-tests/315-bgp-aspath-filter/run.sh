#!/usr/bin/env bash
# 315 - AS-path filter (match on the AS-path regex). A peer announces two prefixes:
# one whose AS-path contains AS 174 and one that does not. teraplane's import filter
# `deny as-path "_174_"` drops the first and permits the rest, so only the clean
# prefix enters the RIB. Tests the AsPathSet condition.
#
#   P1 10.0.0.10 (AS 65011): 203.0.113.0/24 (clean), 198.51.100.0/24 (AS-path has 174)
#     --e315i 10.0.0.1  teraplane
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e315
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
        filter no-174 {
            deny as-path "_174_";
            permit 0.0.0.0/0 orlonger;
        }
        neighbor 10.0.0.10 { peer-as 65011; import no-174; }
    }
}
EOF

# P1 announces both prefixes; 198.51.100.0/24 gets AS 174 prepended into its path.
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane {
    local as 65011; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter {
        if source != RTS_STATIC then reject;
        if net = 198.51.100.0/24 then bgp_path.prepend(174);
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

section "the clean-path prefix is accepted; the one transiting AS 174 is denied"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 accepted (no 174 in path)" || { fail "clean prefix missing"; rib|grep bgp|sed 's/^/  /'; }
sleep 1
if rib | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp"; then fail "198.51.100.0/24 accepted despite AS 174 in its path (as-path filter failed)"; else pass "198.51.100.0/24 denied (as-path _174_ matched)"; fi
bgp | grep -E "10\.0\.0\.10" | grep -qE "2[[:space:]]+1" && pass "show bgp: received=2 accepted=1 (one dropped by as-path)" || info "count columns differ; relying on RIB"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
