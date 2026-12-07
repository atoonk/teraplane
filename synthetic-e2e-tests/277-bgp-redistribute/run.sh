#!/usr/bin/env bash
# 277 - route redistribution. `redistribute static` originates the router's static
# routes into BGP, and `redistribute connected` originates its interface subnets,
# so a peer learns them. We give teraplane a static route (203.0.113.0/24) and a second
# connected subnet (198.51.100.0/24), turn on both redistributions, and confirm
# the BIRD peer learns them from teraplane. Then we remove the static route live and the
# peer withdraws it.
#
#   BIRD 10.0.0.10 --veth-- e277i 10.0.0.1       (teraplane + GoBGP)
#                          e277j 198.51.100.1 --veth-- stub 198.51.100.10
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e277
SOCK="$RUNDIR/$T.sock"

section "Topology: a BIRD peer + a second connected subnet to redistribute"
nsadd $T-r; nsadd $T-s
vlink ${T}i $T-r eth0
vlink ${T}j $T-s eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0; innns $T-r ip route add default via 10.0.0.1
innns $T-s ip addr add 198.51.100.10/24 dev eth0

# teraplane: a static route + both redistributions. $1 lets us drop the static later.
teraplane_conf() { # <static-route-line>
	cat <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 198.51.100.1/24; }
}
routing {
    table main {
$1
    }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        redistribute static;
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; ${2:-} }
    }
}
EOF
}
STATIC="        route 203.0.113.0/24 { next-hop 10.0.0.10; }"
# Phase A: redistribute is ON but the neighbor has NO export filter.
teraplane_conf "$STATIC" "" >"$RUNDIR/teraplane.conf"

# BIRD imports everything teraplane sends, advertises nothing back.
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export none; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# birdlearned <prefix> : does BIRD's table hold this prefix from teraplane?
birdlearned() { for i in $(seq 1 40); do BIRDC show route | grep -qE "$1" && return 0; sleep 0.25; done; return 1; }
birdgone()    { for i in $(seq 1 40); do BIRDC show route | grep -qE "$1" || return 0; sleep 0.25; done; return 1; }

section "the session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail; finish; exit 1; }

section "export default-deny: with no export filter, nothing is advertised"
sleep 2
if BIRDC show route | grep -qE "203\.0\.113\.0/24|198\.51\.100\.0/24"; then
	fail "routes advertised without an export filter"; BIRDC show route | sed 's/^/  bird-rt: /'
else
	pass "the peer learned nothing (redistribution needs an explicit export filter)"
fi

section "add an export filter -> the peer now learns the redistributed routes"
teraplane_conf "$STATIC" "export accept-all;" >"$RUNDIR/teraplane.conf"
expect_ok "config load (add export accept-all)" rc "$SOCK" config load "$RUNDIR/teraplane.conf"
expect_ok "commit" rc "$SOCK" commit -comment add-export
birdlearned "203\.0\.113\.0/24" && pass "BIRD learned 203.0.113.0/24 (redistribute static)" || { fail "static not redistributed"; BIRDC show route | sed 's/^/  bird-rt: /'; }
birdlearned "198\.51\.100\.0/24" && pass "BIRD learned 198.51.100.0/24 (redistribute connected)" || { fail "connected not redistributed"; BIRDC show route | sed 's/^/  bird-rt: /'; }

section "remove the static route live -> the peer withdraws it"
teraplane_conf "" "export accept-all;" >"$RUNDIR/teraplane.conf"   # no static route now
expect_ok "config load (drop the static route)" rc "$SOCK" config load "$RUNDIR/teraplane.conf"
expect_ok "commit" rc "$SOCK" commit -comment drop-static
birdgone "203\.0\.113\.0/24" && pass "BIRD withdrew 203.0.113.0/24 after it was removed" || { fail "route lingered at the peer"; BIRDC show route | sed 's/^/  bird-rt: /'; }
# the connected route is still there (interface unchanged)
BIRDC show route | grep -qE "198\.51\.100\.0/24" && pass "connected 198.51.100.0/24 still advertised" || fail "connected route disappeared"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
