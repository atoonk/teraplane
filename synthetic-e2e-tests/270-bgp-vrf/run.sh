#!/usr/bin/env bash
# 270 - per-neighbor VRF. A BGP neighbor bound to `table red` has its session's
# egress resolved in red's FIB and its learned routes installed into table red
# (not main). Both teraplane interfaces live in red, so the peer, the learned prefix,
# and a client behind teraplane are all in the red VRF. The session reaching
# ESTABLISHED is itself proof the egress used red: the peer 10.0.0.10 is reachable
# ONLY via red's FIB (main has no route to it), so had egress resolved in main the
# session could never come up.
#
#   BIRD 10.0.0.10 (192.0.2.1) --veth-- e270i[red] 10.0.0.1 (teraplane + GoBGP)
#   client 10.0.1.10           --veth-- e270j[red] 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e270
SOCK="$RUNDIR/$T.sock"

section "Topology: peer + client, both interfaces bound to VRF red"
nsadd $T-r
nsadd $T-c
vlink ${T}i $T-r eth0
vlink ${T}j $T-c eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip addr add 192.0.2.1/24 dev eth0
innns $T-r ip route add default via 10.0.0.1
innns $T-c ip addr add 10.0.1.10/24 dev eth0
innns $T-c ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red; address 10.0.0.1/24; }
    ${T}j { driver afpacket; table red; address 10.0.1.1/24; }
}
routing {
    table main { }
    table red { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; table red; import accept-all; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
log stderr all;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local 10.0.0.10 as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export filter { if net = 192.0.2.0/24 then accept; reject; }; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.0.1.1 >/dev/null 2>&1

innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 &
_PIDS+=($!)
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "the session establishes over VRF red (egress had to resolve in red)"
EST=""
for i in $(seq 1 60); do bgp | grep -qiE "10\.0\.0\.10.*ESTABLISHED" && { EST=1; break; }; sleep 0.5; done
[ -n "$EST" ] && pass "neighbor 10.0.0.10 ESTABLISHED (peer reachable only via red's FIB)" \
	|| { fail "session never established"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; }

section "the learned route lands in table red, NOT in main"
red() { rc "$SOCK" show routes -table red 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
main() { rc "$SOCK" show routes -table main 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
INRED=""
for i in $(seq 1 40); do red | grep -qE "^192\.0\.2\.0/24" && { INRED=1; break; }; sleep 0.25; done
[ -n "$INRED" ] && pass "192.0.2.0/24 installed in table red" || { fail "not in red"; red | sed 's/^/  red: /'; }
if main | grep -qE "^192\.0\.2\.0/24"; then fail "192.0.2.0/24 leaked into main"; else pass "192.0.2.0/24 absent from main (VRF isolation)"; fi
rc "$SOCK" show rib -table red 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^192\.0\.2\.0/24[[:space:]]+bgp" >/dev/null \
	&& pass "red RIB shows it with source bgp" || fail "red RIB missing the bgp entry"

section "DATA PLANE: a client in red forwards to the BGP-learned prefix"
expect_ping "client(red) -> 192.0.2.1 via the red BGP route" $T-c 192.0.2.1

section "WITHDRAW clears it from red"
BIRDC disable teraplane >/dev/null
GONE=""
for i in $(seq 1 40); do red | grep -qE "^192\.0\.2\.0/24" || { GONE=1; break; }; sleep 0.25; done
[ -n "$GONE" ] && pass "192.0.2.0/24 withdrawn from red after session down" || fail "route lingered in red"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
