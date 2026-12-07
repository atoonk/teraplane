#!/usr/bin/env bash
# 298 - export filtering prevents a leak OUT to a peer. teraplane redistributes BOTH its
# static route and its connected subnets, but the export filter to the peer permits
# only 203.0.113.0/24. The peer must receive 203.0.113.0/24 and must NOT receive the
# connected link subnet -- the classic "don't leak your internal/connected routes to
# a peer" case that default-deny + a specific export filter must enforce.
#
#   peer 10.0.0.10 (AS 65010) --e298i 10.0.0.1  teraplane  (also connected 10.0.5.0/24 on e298j)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e298
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip route add default via 10.0.0.1
nsadd $T-x; vlink ${T}j $T-x eth0     # a second connected subnet teraplane owns (must NOT leak)
innns $T-x ip addr add 10.0.5.9/24 dev eth0

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.5.1/24; }
}
routing {
    table main {
        route 203.0.113.0/24 { next-hop 10.0.5.9; }
    }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        redistribute static;
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        filter announce   { permit 203.0.113.0/24; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; export announce; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export none; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDP() { innns $T-p birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }

section "peer receives the permitted redistributed route"
ok=""; for i in $(seq 1 40); do BIRDP show route 203.0.113.0/24 2>/dev/null | grep -qE "203\.0\.113" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer received 203.0.113.0/24 (export permitted)" || { fail "peer missing the permitted route"; BIRDP show route|sed 's/^/  P: /'; }

section "peer must NOT receive the connected subnets (no leak)"
sleep 1
if BIRDP show route 10.0.5.0/24 2>/dev/null | grep -qE "10\.0\.5\.0/24"; then fail "LEAK: connected 10.0.5.0/24 advertised to peer"; else pass "10.0.5.0/24 NOT leaked (export default-deny)"; fi
if BIRDP show route 10.0.0.0/24 2>/dev/null | grep -qE "10\.0\.0\.0/24"; then fail "LEAK: connected 10.0.0.0/24 advertised to peer"; else pass "10.0.0.0/24 NOT leaked (export default-deny)"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
