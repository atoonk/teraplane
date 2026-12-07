#!/usr/bin/env bash
# 288 - multiple eBGP peers advertising the SAME prefix. Two eBGP peers advertise
# 203.0.113.0/24; peer-B prepends its AS twice so its AS-path is longer, so BGP
# best-path must pick peer-A (shorter AS-path). teraplane installs exactly ONE copy
# (source bgp, distance 20) via peer-A, and the data plane forwards to a host that
# lives ONLY behind peer-A.
#
#   peer-A 10.0.0.10 (AS 65010, AS-path len 1, hosts 203.0.113.1) --e288i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65020, AS-path len 3)                    --e288j 10.0.1.1
#   client 10.0.2.10                                              --e288k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e288
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip addr add 203.0.113.1/32 dev eth0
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
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65020; import accept-all; }
    }
}
EOF

# peer-A: plain export (AS-path length 1). peer-B: prepend twice (length 3).
cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65020; neighbor 10.0.1.1 as 65001;
    ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65020); bgp_path.prepend(65020); accept; } reject; }; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "a 10.0.0.1" "b 10.0.1.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both eBGP sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both eBGP sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "exactly ONE copy installed, via the shorter-AS-path peer (A)"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.0\.0\.10" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 via 10.0.0.10 (peer-A) as bgp/20" || { fail "wrong winner or source"; rib|grep 203|sed 's/^/  rib: /'; }
n=$(rib | grep -cE "^203\.0\.113\.0/24[[:space:]]")
[ "$n" = "1" ] && pass "installed exactly once (best-path collapsed the two peers)" || { fail "installed $n times"; rib|grep 203|sed 's/^/  rib: /'; }

section "DATA PLANE: client forwards to a host that exists ONLY behind peer-A"
expect_ping "client -> 203.0.113.1 (lives on peer-A only)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
