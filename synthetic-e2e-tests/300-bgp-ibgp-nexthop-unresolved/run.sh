#!/usr/bin/env bash
# 300 - iBGP third-party next-hop resolution. An iBGP peer advertises a prefix
# whose BGP next-hop is NOT the peer itself and NOT directly connected (the classic
# iBGP "next-hop not reachable" situation). teraplane must NOT install a broken FIB entry
# pointing at an unreachable next-hop: the RIB candidate must be UNRESOLVED and the
# destination must be unreachable. Then, once a route to the next-hop exists (added
# statically), the BGP route resolves recursively and installs -- and forwards.
#
#   peer 10.0.1.10 (iBGP AS 65001) advertises 203.0.113.0/24 next-hop 192.0.2.99
#   192.0.2.99 lives on the peer too (reachable only once a static route exists)
#     peer  10.0.1.10 (hosts 192.0.2.99, 203.0.113.1) --e300i 10.0.1.1  teraplane
#     client 10.0.2.10                                 --e300j 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e300
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.1.10/24 dev eth0
innns $T-p ip addr add 192.0.2.99/32 dev eth0
innns $T-p ip addr add 203.0.113.1/32 dev eth0
innns $T-p ip route add default via 10.0.1.1
nsadd $T-c; vlink ${T}j $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0
innns $T-c ip route add default via 10.0.2.1

apply() { # <with-nh-route>
	local nhr=""
	[ -n "$1" ] && nhr="        route 192.0.2.99/32 { next-hop 10.0.1.10; }"
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.1.1/24; }
    ${T}j { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main {
$nhr
    }
    bgp {
        local-as 65001;
        router-id 10.0.1.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; }
    }
}
EOF
}

# iBGP peer advertises 203.0.113.0/24 but rewrites the next-hop to 192.0.2.99
# (a third party), NOT itself -- so the next-hop is unreachable until we add a route.
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65001; neighbor 10.0.1.1 as 65001;
    ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_next_hop = 192.0.2.99; accept; } reject; }; };
}
EOF

apply ""   # start WITHOUT a route to the next-hop
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.0.2.1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log"|tail; finish; exit 1; }

section "1. next-hop 192.0.2.99 is unreachable -> route must NOT install into the FIB"
sleep 2
# The candidate may be present as unresolved, or absent; either way it must NOT be active/selected.
if rib | grep -E "^203\.0\.113\.0/24[[:space:]]" | grep -qE "active|selected"; then
	fail "203.0.113.0/24 installed despite unreachable next-hop"; rib|grep -E "203\.0\.113|192\.0\.2"|sed 's/^/  /'
else
	pass "203.0.113.0/24 NOT active (unresolved next-hop, no broken FIB entry)"
fi
expect_noping "client -/-> 203.0.113.1 (next-hop unresolved)" $T-c 203.0.113.1

section "2. add a route to the next-hop -> BGP route resolves recursively + forwards"
reload with-nh add-nh-route
ok=""; for i in $(seq 1 40); do rib | grep -E "^203\.0\.113\.0/24[[:space:]]" | grep -qE "active"; [ $? -eq 0 ] && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 now active (recursively resolved via 192.0.2.99)" || { fail "did not resolve after adding next-hop route"; rib|grep -E "203\.0\.113|192\.0\.2"|sed 's/^/  /'; }
expect_ping "client -> 203.0.113.1 (recursive iBGP route now forwards)" $T-c 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
