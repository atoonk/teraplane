#!/usr/bin/env bash
# 317 - AS-path prepend on export. teraplane redistributes two static routes and exports
# them to a peer; one export rule prepends teraplane's AS twice. The peer must see that
# prefix with the extra prepends in its AS-path, and the other prefix with the normal
# single-AS path. Tests the AsPrepend set action.
#
#   peer 10.0.0.10 (AS 65020, receiver) --e317i 10.0.0.1  teraplane
#   teraplane originates 203.0.113.0/24 (prepended x2) and 198.51.100.0/24 (plain)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e317
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip route add default via 10.0.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main {
        route 203.0.113.0/24 { next-hop 10.0.0.10; }
        route 198.51.100.0/24 { next-hop 10.0.0.10; }
    }
    bgp {
 local-as 65001; router-id 10.0.0.1;
        redistribute static;
        filter announce {
            permit 203.0.113.0/24 then { as-prepend 65001 65001; }
            permit 198.51.100.0/24;
        }
        neighbor 10.0.0.10 { peer-as 65020; export announce; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol bgp teraplane { local as 65020; neighbor 10.0.0.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
P() { innns $T-p birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
aspath() { P show route "$1" all 2>/dev/null | grep -iE "as_path" | head -1; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }

section "the prepended prefix carries teraplane's AS three times"
ok=""; for i in $(seq 1 40); do P show route 203.0.113.0/24 2>/dev/null | grep -qE "203\.0\.113" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer received 203.0.113.0/24" || { fail "prepended prefix not received"; P show route|sed 's/^/  P: /'; }
ap="$(aspath 203.0.113.0/24)"; info "203.0.113.0/24 as_path:$ap"
echo "$ap" | grep -qE "65001[[:space:]]+65001[[:space:]]+65001" && pass "AS-path is 65001 65001 65001 (prepended x2)" || fail "AS-path not prepended as expected"

section "the plain prefix carries teraplane's AS once"
ok=""; for i in $(seq 1 40); do P show route 198.51.100.0/24 2>/dev/null | grep -qE "198\.51\.100" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer received 198.51.100.0/24" || fail "plain prefix not received"
ap2="$(aspath 198.51.100.0/24)"; info "198.51.100.0/24 as_path:$ap2"
if echo "$ap2" | grep -qE "65001[[:space:]]+65001"; then fail "plain prefix was also prepended"; else pass "plain prefix AS-path is a single 65001 (not prepended)"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
