#!/usr/bin/env bash
# 291 - eBGP is preferred over iBGP at EQUAL AS-path length. Two peers advertise the
# same prefix: one eBGP (AS 65002, AS-path len 1) and one iBGP (AS 65001, made
# AS-path len 1 by a prepend, next-hop-self, default local_pref). With everything
# equal up to the eBGP-vs-iBGP tiebreak, best-path must pick the eBGP path, so teraplane
# installs it as source bgp (distance 20), NOT bgp-ibgp/200. The data plane forwards
# to a host that lives ONLY behind the eBGP peer.
#
#   eBGP peer 10.0.0.10 (AS 65002, hosts 203.0.113.1)  --e291i 10.0.0.1  teraplane
#   iBGP peer 10.0.1.10 (AS 65001, AS-path len 1)       --e291j 10.0.1.1
#   client 10.0.2.10                                    --e291k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e291
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-e; vlink ${T}i $T-e eth0
innns $T-e ip addr add 10.0.0.10/24 dev eth0
innns $T-e ip addr add 203.0.113.1/32 dev eth0
innns $T-e ip route add default via 10.0.0.1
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
        neighbor 10.0.0.10 { peer-as 65002; import accept-all; }   # eBGP
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; }   # iBGP
    }
}
EOF

# eBGP peer: plain export, AS-path becomes [65002] (length 1).
cat >"$RUNDIR/bird-e.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65002; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF
# iBGP peer: prepend one AS so AS-path is also length 1; next-hop-self; default local_pref.
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65001; neighbor 10.0.1.1 as 65001;
    ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65099); accept; } reject; }; next hop self; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "e 10.0.0.1" "b 10.0.1.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-e bird -f -c "$RUNDIR/bird-e.conf" -s "$RUNDIR/bird-e.ctl" >"$RUNDIR/bird-e.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED (1 eBGP + 1 iBGP)" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "eBGP beats iBGP at equal AS-path -> installed as bgp/20 via the eBGP peer"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.0\.0\.10" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 via 10.0.0.10 as bgp/20 (eBGP preferred)" || { fail "eBGP did not win"; rib|grep 203|sed 's/^/  rib: /'; }
if rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp-ibgp"; then fail "route wrongly present as bgp-ibgp"; else pass "not installed as bgp-ibgp (iBGP lost)"; fi

section "DATA PLANE: forwards to a host that exists ONLY behind the eBGP peer"
expect_ping "client -> 203.0.113.1 (via eBGP peer)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
