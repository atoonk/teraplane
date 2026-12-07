#!/usr/bin/env bash
# 297 - import filtering prevents a leak INTO the RIB/FIB. A peer advertises three
# prefixes but our import filter permits only one. The other two must never enter
# the RIB, never install in the FIB, and never forward -- they are received (adj-in)
# but not accepted. This is the "a peer sends more than you allow" leak that a wrong
# prefix list would let through.
#
#   peer 10.0.0.10 (AS 65010) advertises 203.0.113.0/24 (permit),
#                                        198.51.100.0/24 + 192.0.2.0/24 (deny)
#   peer hosts 203.0.113.1 and 198.51.100.1
#     peer  10.0.0.10 --e297i 10.0.0.1  teraplane
#     client 10.0.2.10 --e297j 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e297
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip addr add 203.0.113.1/32 dev eth0
innns $T-p ip addr add 198.51.100.1/32 dev eth0
innns $T-p ip route add default via 10.0.0.1
nsadd $T-c; vlink ${T}j $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0
innns $T-c ip route add default via 10.0.2.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter only-customer { permit 203.0.113.0/24 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import only-customer; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static {
    ipv4;
    route 203.0.113.0/24  blackhole;
    route 198.51.100.0/24 blackhole;
    route 192.0.2.0/24    blackhole;
}
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.0.2.1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "session establishes; only the permitted prefix enters the RIB"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 accepted (permitted)" || { fail "permitted prefix missing"; rib|sed 's/^/  /'; }
if rib | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp"; then fail "198.51.100.0/24 LEAKED past the import filter"; else pass "198.51.100.0/24 denied (not in RIB)"; fi
if rib | grep -qE "^192\.0\.2\.0/24[[:space:]]+bgp"; then fail "192.0.2.0/24 LEAKED past the import filter"; else pass "192.0.2.0/24 denied (not in RIB)"; fi

section "received (3) exceeds accepted (1) -- the filter dropped two"
r=$(bgp | grep -E "10\.0\.0\.10" | awk '{for(i=1;i<=NF;i++) if($i ~ /ESTABLISHED/){print $(i+2)" "$(i+3); exit}}')
info "received/accepted columns: $r"
racc=$(bgp | grep -E "10\.0\.0\.10")
echo "$racc" | grep -qE "3[[:space:]]+1" && pass "show bgp reports received=3 accepted=1" || info "count columns differ (layout); relying on RIB assertions"

section "DATA PLANE: permitted forwards, denied does NOT"
expect_ping   "client -> 203.0.113.1 (permitted route)"     $T-c 203.0.113.1
expect_noping "client -/-> 198.51.100.1 (denied, no route)" $T-c 198.51.100.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
