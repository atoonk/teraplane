#!/usr/bin/env bash
# 285 - multiple iBGP peers advertising the SAME prefix. Two iBGP peers (both in
# our AS 65001) advertise 198.51.100.0/24 with next-hop-self; peer-A tags it with a
# higher LOCAL_PREF (200 vs 100), so BGP best-path must pick peer-A. teraplane must
# install exactly ONE copy (source bgp-ibgp, distance 200) via peer-A, and the data
# plane must forward to a host that lives ONLY behind peer-A -- proving the winner,
# not the loser, is programmed into the FIB.
#
#   peer-A 10.0.0.10 (AS 65001, local_pref 200, hosts 198.51.100.1) --e285i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65001, local_pref 100)                     --e285j 10.0.1.1
#   client 10.0.2.10                                                --e285k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e285
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip addr add 198.51.100.1/32 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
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

# iBGP peer: same AS, next-hop-self, chosen LOCAL_PREF. local_pref only rides iBGP.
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

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both iBGP sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both iBGP sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "exactly ONE copy installed, via the higher-local-pref peer (A)"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp-ibgp[[:space:]]+200.*10\.0\.0\.10" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "198.51.100.0/24 via 10.0.0.10 (peer-A) as bgp-ibgp/200" || { fail "wrong winner or source"; rib|grep 198|sed 's/^/  rib: /'; }
n=$(rib | grep -cE "^198\.51\.100\.0/24[[:space:]]")
[ "$n" = "1" ] && pass "installed exactly once (best-path collapsed the two peers)" || { fail "installed $n times"; rib|grep 198|sed 's/^/  rib: /'; }

section "DATA PLANE: client forwards to a host that exists ONLY behind peer-A"
expect_ping "client -> 198.51.100.1 (lives on peer-A only)" $T-c 198.51.100.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
