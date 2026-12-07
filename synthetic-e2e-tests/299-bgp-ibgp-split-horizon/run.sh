#!/usr/bin/env bash
# 299 - iBGP split-horizon. A route LEARNED from one iBGP peer must NOT be
# re-advertised to another iBGP peer (the classic loop-prevention rule that forces
# iBGP full-mesh / route-reflectors). teraplane has two iBGP peers A and B and exports
# everything (accept-all). Peer A advertises 198.51.100.0/24; peer B must NOT
# receive it. To prove the export path itself works, teraplane also redistributes a
# connected subnet, which peer B SHOULD receive -- so "B gets the connected route
# but not A's iBGP route" is split-horizon working, not a dead session.
#
#   peer-A 10.0.0.10 (iBGP AS 65001) --e299i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (iBGP AS 65001) --e299j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e299
SOCK="$RUNDIR/$T.sock"

section "Topology: two iBGP peers"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65001; import accept-all; export accept-all; }
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; export accept-all; }
    }
}
EOF

# peer-A originates 198.51.100.0/24 over iBGP (next-hop-self so it is resolvable).
cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane {
    local as 65001; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; next hop self; };
}
EOF
# peer-B originates nothing; it just receives.
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol bgp teraplane {
    local as 65001; neighbor 10.0.1.1 as 65001;
    ipv4 { import all; export none; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
BIRDB() { innns $T-b birdc -s "$RUNDIR/bird-b.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both iBGP sessions establish + teraplane learns A's route"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both iBGP sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }
ok=""; for i in $(seq 1 40); do rib | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp-ibgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "teraplane learned 198.51.100.0/24 from peer-A (iBGP)" || { fail "route not learned from A"; rib|grep 198|sed 's/^/  /'; }

section "peer-B receives teraplane's redistributed connected route (export path works)"
ok=""; for i in $(seq 1 40); do BIRDB show route | grep -qE "10\.0\.[01]\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer-B received a teraplane connected route" || { fail "peer-B got nothing (session/export broken, test inconclusive)"; BIRDB show route | sed 's/^/  B: /'; }

section "SPLIT-HORIZON: peer-B must NOT receive A's iBGP-learned route"
leak=""; for i in $(seq 1 10); do BIRDB show route 198.51.100.0/24 2>/dev/null | grep -qE "198\.51\.100" && { leak=1; break; }; sleep 0.3; done
[ -z "$leak" ] && pass "198.51.100.0/24 NOT re-advertised to peer-B (iBGP split-horizon honored)" \
	|| { fail "LEAK: iBGP route re-advertised to another iBGP peer"; BIRDB show route 198.51.100.0/24 | sed 's/^/  B: /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
