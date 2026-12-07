#!/usr/bin/env bash
# 283 - PROBE: the SAME prefix advertised by two eBGP peers in DIFFERENT VRFs.
# Each peer lives in its own table (red / blue) and both advertise 203.0.113.0/24
# with a different next-hop. Correct behavior for a VRF-aware router: red's FIB
# forwards the prefix via the red peer, blue's via the blue peer -- the two tables
# are independent routing domains and must each install their own best path.
#
#   BIRD-red  10.0.0.10 (AS 65010) --veth-- e283i[red]  10.0.0.1  teraplane
#   BIRD-blue 10.1.0.10 (AS 65020) --veth-- e283j[blue] 10.1.0.1
#   both advertise 203.0.113.0/24
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e283
SOCK="$RUNDIR/$T.sock"

section "Topology: two eBGP peers, one per VRF, same prefix"
nsadd $T-r; vlink ${T}i $T-r eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.1.0.10/24 dev eth0
innns $T-b ip route add default via 10.1.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;  address 10.0.0.1/24; }
    ${T}j { driver afpacket; table blue; address 10.1.0.1/24; }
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

cat >"$RUNDIR/bird-red.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export all; };
}
EOF
cat >"$RUNDIR/bird-blue.conf" <<EOF
router id 10.1.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane {
    local as 65020; neighbor 10.1.0.1 as 65001;
    ipv4 { import all; export all; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird-red.conf"  -s "$RUNDIR/bird-r.ctl" >"$RUNDIR/bird-r.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-blue.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; bgp | sed 's/^/  bgp: /'; finish; exit 1; }
sleep 2

section "the SAME prefix must install in BOTH tables, each via its own peer"
red  | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp" && info "red has it"  || true
blue | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp" && info "blue has it" || true
if red | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.0\.0\.10"; then pass "red: 203.0.113.0/24 via 10.0.0.10"; else fail "red MISSING 203.0.113.0/24 via its own peer"; fi
if blue | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.1\.0\.10"; then pass "blue: 203.0.113.0/24 via 10.1.0.10"; else fail "blue MISSING 203.0.113.0/24 via its own peer"; fi

section "diagnostic dump"
echo "--- red RIB ---";  red  | sed 's/^/  /'
echo "--- blue RIB ---"; blue | sed 's/^/  /'

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
