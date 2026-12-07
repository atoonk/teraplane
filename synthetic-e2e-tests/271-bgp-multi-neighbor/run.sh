#!/usr/bin/env bash
# 271 - multiple BGP neighbors and best-path selection. Two BIRD peers each
# advertise a distinct prefix plus a common overlapping prefix. teraplane learns both
# distinct prefixes (one per peer) and selects exactly ONE best path for the
# overlapping prefix. Both learned routes forward.
#
#   BIRD1 65010 10.0.0.10 (192.0.2.1)    --veth-- e271i 10.0.0.1 (teraplane)
#   BIRD2 65020 10.0.1.10 (198.51.100.1) --veth-- e271j 10.0.1.1
#   both also advertise 10.200.0.0/16
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e271
SOCK="$RUNDIR/$T.sock"

section "Topology: two peers on two interfaces"
nsadd $T-r1; nsadd $T-r2
vlink ${T}i $T-r1 eth0
vlink ${T}j $T-r2 eth0
innns $T-r1 ip addr add 10.0.0.10/24 dev eth0
innns $T-r1 ip addr add 192.0.2.1/24 dev eth0
innns $T-r1 ip addr add 10.200.0.1/16 dev eth0
innns $T-r1 ip route add default via 10.0.0.1
innns $T-r2 ip addr add 10.0.1.10/24 dev eth0
innns $T-r2 ip addr add 198.51.100.1/24 dev eth0
innns $T-r2 ip route add default via 10.0.1.1

# Each peer exports its own /24 plus the shared 10.200.0.0/16.
bird_conf() { # <rid> <as> <peer> <ownprefix>
	cat <<EOF
router id $1;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as $2;
    neighbor $3 as 65001;
    ipv4 { import all; export filter { if net = $4 || net = 10.200.0.0/16 then accept; reject; }; };
}
EOF
}
bird_conf 10.0.0.10 65010 10.0.0.1 192.0.2.0/24    >"$RUNDIR/bird1.conf"
bird_conf 10.0.1.10 65020 10.0.1.1 198.51.100.0/24 >"$RUNDIR/bird2.conf"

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
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65020; import accept-all; }
    }
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r2 ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-r1 bird -f -c "$RUNDIR/bird1.conf" -s "$RUNDIR/bird1.ctl" >"$RUNDIR/bird1.log" 2>&1 & _PIDS+=($!)
innns $T-r2 bird -f -c "$RUNDIR/bird2.conf" -s "$RUNDIR/bird2.ctl" >"$RUNDIR/bird2.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
wait_est() { for i in $(seq 1 60); do bgp | grep -qE "$1.*ESTABLISHED" && return 0; sleep 0.5; done; return 1; }
wait_have() { for i in $(seq 1 40); do rib | grep -qE "$1" && return 0; sleep 0.25; done; return 1; }

section "both sessions establish"
wait_est 10.0.0.10 && pass "r1 ESTABLISHED" || fail "r1 not established"
wait_est 10.0.1.10 && pass "r2 ESTABLISHED" || fail "r2 not established"

section "each peer's distinct prefix is learned"
wait_have "^192\.0\.2\.0/24[[:space:]]+bgp" && pass "192.0.2.0/24 learned (r1)" || fail "r1 prefix missing"
wait_have "^198\.51\.100\.0/24[[:space:]]+bgp" && pass "198.51.100.0/24 learned (r2)" || fail "r2 prefix missing"

section "the overlapping prefix has exactly one best path"
wait_have "^10\.200\.0\.0/16[[:space:]]+bgp" && pass "10.200.0.0/16 learned" || fail "overlap prefix missing"
N=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE "^10\.200\.0\.0/16")
[ "$N" = "1" ] && pass "10.200.0.0/16 installed once (single best path)" || fail "expected 1 FIB entry for the overlap, got $N"
NH=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^10\.200\.0\.0/16" | grep -oE "10\.0\.[01]\.10" | head -1)
[ "$NH" = "10.0.0.10" -o "$NH" = "10.0.1.10" ] && pass "best next-hop is one of the two peers ($NH)" || fail "unexpected next-hop: $NH"

section "both distinct routes forward"
expect_ping "teraplane resolves via r1's prefix (192.0.2.1)" $T-r2 192.0.2.1
expect_ping "teraplane resolves via r2's prefix (198.51.100.1)" $T-r1 198.51.100.1

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
