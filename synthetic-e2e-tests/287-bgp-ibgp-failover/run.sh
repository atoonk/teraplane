#!/usr/bin/env bash
# 287 - iBGP best-path failover. Two iBGP peers advertise the SAME prefix; peer-A
# wins on a higher LOCAL_PREF. Kill peer-A's session and teraplane must re-select peer-B
# and re-program the FIB; bring A back and it reclaims. Both peers host the
# destination, so forwarding stays up across the switch (proving no black hole) while
# the RIB next-hop tracks the surviving/best peer.
#
#   peer-A 10.0.0.10 (iBGP, local_pref 200, hosts 198.51.100.1) --e287i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (iBGP, local_pref 100, hosts 198.51.100.1) --e287j 10.0.1.1
#   client 10.0.2.10                                            --e287k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e287
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip addr add 198.51.100.1/32 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip addr add 198.51.100.1/32 dev eth0
innns $T-b ip route add default via 10.0.1.1
nsadd $T-c; vlink ${T}k $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0
innns $T-c ip route add default via 10.0.2.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
    ${T}k { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65001; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; }
    }
}
EOF

birdconf() { # <file> <routerid> <peer-gw> <localpref>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane {
    local as 65001; neighbor $3 as 65001;
    ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_local_pref = $4; accept; } reject; }; next hop self; };
}
EOF
}
birdconf "$RUNDIR/bird-a.conf" 10.0.0.10 10.0.0.1 200
birdconf "$RUNDIR/bird-b.conf" 10.0.1.10 10.0.1.1 100

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "a 10.0.0.1" "b 10.0.1.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
BIRDA() { innns $T-a birdc -s "$RUNDIR/bird-a.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
nh_of() { rib | grep -E "^198\.51\.100\.0/24[[:space:]]+bgp-ibgp" | grep active | awk '{print $5}'; }
wait_nh() { for i in $(seq 1 40); do [ "$(nh_of)" = "$1" ] && return 0; sleep 0.25; done; return 1; }

section "both sessions establish; peer-A (local_pref 200) wins"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
wait_nh 10.0.0.10 && pass "198.51.100.0/24 active via peer-A (10.0.0.10)" || { fail "A not chosen"; rib|grep 198|sed 's/^/  /'; }
expect_ping "client -> 198.51.100.1 (via A)" $T-c 198.51.100.1

section "FAILOVER: disable peer-A's session -> teraplane re-selects peer-B"
BIRDA disable teraplane >/dev/null
wait_nh 10.0.1.10 && pass "failed over to peer-B (10.0.1.10)" || { fail "did not fail over to B"; rib|grep 198|sed 's/^/  /'; }
expect_ping "client -> 198.51.100.1 (now via B, forwarding stayed up)" $T-c 198.51.100.1

section "RECOVER: re-enable peer-A -> it reclaims the best path"
BIRDA enable teraplane >/dev/null
wait_nh 10.0.0.10 && pass "peer-A reclaimed the best path (10.0.0.10)" || { fail "A did not reclaim"; rib|grep 198|sed 's/^/  /'; }
expect_ping "client -> 198.51.100.1 (via A again)" $T-c 198.51.100.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
