#!/usr/bin/env bash
# 282 - per-VRF isolation with DIFFERENT prefixes. Two eBGP peers, one in red and
# one in blue, each advertising a DIFFERENT prefix. Each prefix must land in its
# own table only (not the other), and a client in each VRF forwards to its own
# table's prefix but NOT to the other VRF's prefix (routing-domain isolation).
#
#   peer-red  10.0.0.10 (AS 65010, hosts 203.0.113.1) --e282i[red]  10.0.0.1  teraplane
#   client-red 10.0.1.10                               --e282j[red]  10.0.1.1
#   peer-blue 10.1.0.10 (AS 65020, hosts 198.51.100.1) --e282k[blue] 10.1.0.1
#   client-blue 10.1.1.10                              --e282l[blue] 10.1.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e282
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-pr; vlink ${T}i $T-pr eth0
innns $T-pr ip addr add 10.0.0.10/24 dev eth0
innns $T-pr ip addr add 203.0.113.1/24 dev eth0
innns $T-pr ip route add default via 10.0.0.1
nsadd $T-cr; vlink ${T}j $T-cr eth0
innns $T-cr ip addr add 10.0.1.10/24 dev eth0
innns $T-cr ip route add default via 10.0.1.1
nsadd $T-pb; vlink ${T}k $T-pb eth0
innns $T-pb ip addr add 10.1.0.10/24 dev eth0
innns $T-pb ip addr add 198.51.100.1/24 dev eth0
innns $T-pb ip route add default via 10.1.0.1
nsadd $T-cb; vlink ${T}l $T-cb eth0
innns $T-cb ip addr add 10.1.1.10/24 dev eth0
innns $T-cb ip route add default via 10.1.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;  address 10.0.0.1/24; }
    ${T}j { driver afpacket; table red;  address 10.0.1.1/24; }
    ${T}k { driver afpacket; table blue; address 10.1.0.1/24; }
    ${T}l { driver afpacket; table blue; address 10.1.1.1/24; }
}
routing {
    table main { }
    table red  { }
    table blue { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; table red;  import accept-all; }
        neighbor 10.1.0.10 { peer-as 65020; table blue; import accept-all; }
    }
}
EOF

birdconf() { # <file> <routerid> <localas> <peer-gw> <prefix>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol static { ipv4; route $5 via "eth0"; }
protocol bgp teraplane {
    local as $3; neighbor $4 as 65001;
    ipv4 { import all; export where source ~ [ RTS_STATIC, RTS_DEVICE ]; };
}
EOF
}
birdconf "$RUNDIR/bird-red.conf"  10.0.0.10 65010 10.0.0.1 203.0.113.0/24
birdconf "$RUNDIR/bird-blue.conf" 10.1.0.10 65020 10.1.0.1 198.51.100.0/24

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for ns in pr cr pb cb; do innns $T-$ns ping -c1 -W1 "$(case $ns in pr)echo 10.0.0.1;; cr)echo 10.0.1.1;; pb)echo 10.1.0.1;; cb)echo 10.1.1.1;; esac)" >/dev/null 2>&1; done
innns $T-pr bird -f -c "$RUNDIR/bird-red.conf"  -s "$RUNDIR/bird-r.ctl" >"$RUNDIR/bird-r.log" 2>&1 & _PIDS+=($!)
innns $T-pb bird -f -c "$RUNDIR/bird-blue.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "each prefix in its OWN table only"
ok=""; for i in $(seq 1 40); do red | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "red has 203.0.113.0/24" || fail "red missing its prefix"
ok=""; for i in $(seq 1 40); do blue | grep -qE "^198\.51\.100\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "blue has 198.51.100.0/24" || fail "blue missing its prefix"
if red  | grep -qE "^198\.51\.100\.0/24"; then fail "blue's prefix LEAKED into red"; else pass "red does not have blue's prefix"; fi
if blue | grep -qE "^203\.0\.113\.0/24"; then fail "red's prefix LEAKED into blue"; else pass "blue does not have red's prefix"; fi

section "DATA PLANE: each client reaches its own VRF's prefix, not the other's"
expect_ping   "client-red -> 203.0.113.1 (red route)"   $T-cr 203.0.113.1
expect_ping   "client-blue -> 198.51.100.1 (blue route)" $T-cb 198.51.100.1
expect_noping "client-red -/-> 198.51.100.1 (VRF isolation)" $T-cr 198.51.100.1
expect_noping "client-blue -/-> 203.0.113.1 (VRF isolation)" $T-cb 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
