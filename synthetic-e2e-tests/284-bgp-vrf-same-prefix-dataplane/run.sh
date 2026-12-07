#!/usr/bin/env bash
# 284 - the SAME prefix in two VRFs, proven on the DATA PLANE. Both peers advertise
# 203.0.113.0/24 but each actually hosts a DIFFERENT host inside it (red peer owns
# 203.0.113.1, blue peer owns 203.0.113.2). A client in red pinging 203.0.113.1
# must be forwarded via the red peer; a client in blue pinging 203.0.113.2 via the
# blue peer. Since 203.0.113.2 lives only behind the blue peer, red reaching it
# would prove a cross-VRF leak. This is the data-plane proof of the per-VRF
# best-path fix (each table installs its own copy of the shared prefix).
#
#   peer-red  10.0.0.10 (AS 65010, hosts 203.0.113.1) --e284i[red]  10.0.0.1  teraplane
#   client-red 10.0.1.10                               --e284j[red]  10.0.1.1
#   peer-blue 10.1.0.10 (AS 65020, hosts 203.0.113.2) --e284k[blue] 10.1.0.1
#   client-blue 10.1.1.10                              --e284l[blue] 10.1.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e284
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-pr; vlink ${T}i $T-pr eth0
innns $T-pr ip addr add 10.0.0.10/24 dev eth0
innns $T-pr ip addr add 203.0.113.1/32 dev eth0
innns $T-pr ip route add default via 10.0.0.1
nsadd $T-cr; vlink ${T}j $T-cr eth0
innns $T-cr ip addr add 10.0.1.10/24 dev eth0
innns $T-cr ip route add default via 10.0.1.1
nsadd $T-pb; vlink ${T}k $T-pb eth0
innns $T-pb ip addr add 10.1.0.10/24 dev eth0
innns $T-pb ip addr add 203.0.113.2/32 dev eth0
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

# both peers advertise the SAME 203.0.113.0/24 (a static blackhole is enough to
# originate it; the /32 host address is what actually answers the ping).
birdconf() { # <file> <routerid> <localas> <peer-gw>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as $3; neighbor $4 as 65001;
    ipv4 { import all; export where source = RTS_STATIC; };
}
EOF
}
birdconf "$RUNDIR/bird-red.conf"  10.0.0.10 65010 10.0.0.1
birdconf "$RUNDIR/bird-blue.conf" 10.1.0.10 65020 10.1.0.1

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "pr 10.0.0.1" "cr 10.0.1.1" "pb 10.1.0.1" "cb 10.1.1.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-pr bird -f -c "$RUNDIR/bird-red.conf"  -s "$RUNDIR/bird-r.ctl" >"$RUNDIR/bird-r.log" 2>&1 & _PIDS+=($!)
innns $T-pb bird -f -c "$RUNDIR/bird-blue.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish + the shared prefix lands in both tables"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
ok=""; for i in $(seq 1 40); do red | grep -qE "^203\.0\.113\.0/24.*10\.0\.0\.10" && blue | grep -qE "^203\.0\.113\.0/24.*10\.1\.0\.10" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 in red via 10.0.0.10 AND in blue via 10.1.0.10" || { fail "shared prefix not in both tables"; red|grep 203|sed 's/^/  red: /'; blue|grep 203|sed 's/^/  blue: /'; }

section "DATA PLANE: each client reaches ITS peer's host inside the shared prefix"
expect_ping   "client-red -> 203.0.113.1 (red peer's host, via red copy)"   $T-cr 203.0.113.1
expect_ping   "client-blue -> 203.0.113.2 (blue peer's host, via blue copy)" $T-cb 203.0.113.2
# 203.0.113.2 only exists behind the blue peer; red reaching it = cross-VRF leak
expect_noping "client-red -/-> 203.0.113.2 (no cross-VRF leak)" $T-cr 203.0.113.2
expect_noping "client-blue -/-> 203.0.113.1 (no cross-VRF leak)" $T-cb 203.0.113.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
