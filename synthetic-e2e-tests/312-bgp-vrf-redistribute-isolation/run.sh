#!/usr/bin/env bash
# 312 - per-table redistribution isolation. `redistribute connected` must originate,
# into each table's speaker, ONLY that table's connected subnets. Table A has a
# peer and an A-only subnet (10.5.0.0/24); table B has a peer and a B-only subnet
# (10.6.0.0/24). Peer A must receive A's subnet and NOT B's; peer B the reverse.
# Tests the per-table redistributeRoutes(full, table, ...) path.
#
#   peerA 10.0.0.10 [A] --e312i[A] 10.0.0.1  teraplane  (A-only subnet 10.5.0.1/24 on e312m[A])
#   peerB 10.1.0.10 [B] --e312j[B] 10.1.0.1         (B-only subnet 10.6.0.1/24 on e312n[B])
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e312
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.1.0.10/24 dev eth0
innns $T-b ip route add default via 10.1.0.1
# A-only and B-only connected subnets (no peers, just something to redistribute)
nsadd $T-x; vlink ${T}m $T-x eth0; innns $T-x ip addr add 10.5.0.9/24 dev eth0
nsadd $T-y; vlink ${T}n $T-y eth0; innns $T-y ip addr add 10.6.0.9/24 dev eth0

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table A; address 10.0.0.1/24; }
    ${T}m { driver afpacket; table A; address 10.5.0.1/24; }
    ${T}j { driver afpacket; table B; address 10.1.0.1/24; }
    ${T}n { driver afpacket; table B; address 10.6.0.1/24; }
}
routing {
    table main { } table A { } table B { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; table A; import accept-all; export accept-all; }
        neighbor 10.1.0.10 { peer-as 65021; table B; import accept-all; export accept-all; }
    }
}
EOF

recvonly() { cat >"$1" <<EOF
router id $2;
protocol device { }
protocol bgp teraplane { local as $3; neighbor $4 as 65001; ipv4 { import all; export none; }; }
EOF
}
recvonly "$RUNDIR/bird-a.conf" 10.0.0.10 65011 10.0.0.1
recvonly "$RUNDIR/bird-b.conf" 10.1.0.10 65021 10.1.0.1

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
BA() { innns $T-a birdc -s "$RUNDIR/bird-a.ctl" "$@" 2>/dev/null; }
BB() { innns $T-b birdc -s "$RUNDIR/bird-b.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "peer A receives table A's connected subnet, NOT table B's"
ok=""; for i in $(seq 1 40); do BA show route 10.5.0.0/24 2>/dev/null | grep -qE "10\.5\.0" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer A received A's subnet 10.5.0.0/24" || { fail "A missing its own subnet"; BA show route|sed 's/^/  A: /'; }
sleep 1
if BA show route 10.6.0.0/24 2>/dev/null | grep -qE "10\.6\.0"; then fail "peer A got B's subnet 10.6.0.0/24 (redistribute leaked across VRF)"; else pass "peer A did NOT get B's subnet 10.6.0.0/24"; fi
if BA show route 10.1.0.0/24 2>/dev/null | grep -qE "10\.1\.0\.0/24"; then fail "peer A got B's link subnet 10.1.0.0/24"; else pass "peer A did NOT get B's link subnet"; fi

section "peer B receives table B's connected subnet, NOT table A's"
ok=""; for i in $(seq 1 40); do BB show route 10.6.0.0/24 2>/dev/null | grep -qE "10\.6\.0" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer B received B's subnet 10.6.0.0/24" || { fail "B missing its own subnet"; BB show route|sed 's/^/  B: /'; }
if BB show route 10.5.0.0/24 2>/dev/null | grep -qE "10\.5\.0"; then fail "peer B got A's subnet 10.5.0.0/24 (redistribute leaked across VRF)"; else pass "peer B did NOT get A's subnet 10.5.0.0/24"; fi
if BB show route 10.0.0.0/24 2>/dev/null | grep -qE "10\.0\.0\.0/24"; then fail "peer B got A's link subnet 10.0.0.0/24"; else pass "peer B did NOT get A's link subnet"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
