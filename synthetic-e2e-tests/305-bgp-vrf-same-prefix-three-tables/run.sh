#!/usr/bin/env bash
# 305 - the same prefix advertised into THREE VRFs by three peers must install three
# independent copies, each in its own table via its own peer. Scales the per-VRF
# best-path fix beyond two tables and confirms no table starves another.
#
#   peer-red   10.0.0.10 (AS 65010, hosts 203.0.113.1) --e305i[red]   10.0.0.1 teraplane
#   peer-blue  10.1.0.10 (AS 65020, hosts 203.0.113.2) --e305j[blue]  10.1.0.1
#   peer-green 10.2.0.10 (AS 65030, hosts 203.0.113.3) --e305k[green] 10.2.0.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e305
SOCK="$RUNDIR/$T.sock"

section "Topology: three peers, three VRFs, one shared prefix"
nsadd $T-r >/dev/null 2>&1; vlink ${T}i $T-r eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0; innns $T-r ip addr add 203.0.113.1/32 dev eth0; innns $T-r ip route add default via 10.0.0.1
nsadd $T-b >/dev/null 2>&1; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.1.0.10/24 dev eth0; innns $T-b ip addr add 203.0.113.2/32 dev eth0; innns $T-b ip route add default via 10.1.0.1
nsadd $T-g >/dev/null 2>&1; vlink ${T}k $T-g eth0
innns $T-g ip addr add 10.2.0.10/24 dev eth0; innns $T-g ip addr add 203.0.113.3/32 dev eth0; innns $T-g ip route add default via 10.2.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;   address 10.0.0.1/24; }
    ${T}j { driver afpacket; table blue;  address 10.1.0.1/24; }
    ${T}k { driver afpacket; table green; address 10.2.0.1/24; }
}
routing {
    table main { } table red { } table blue { } table green { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; table red;   import accept-all; }
        neighbor 10.1.0.10 { peer-as 65020; table blue;  import accept-all; }
        neighbor 10.2.0.10 { peer-as 65030; table green; import accept-all; }
    }
}
EOF

birdconf() { cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
birdconf "$RUNDIR/bird-r.conf" 10.0.0.10 65010 10.0.0.1
birdconf "$RUNDIR/bird-b.conf" 10.1.0.10 65020 10.1.0.1
birdconf "$RUNDIR/bird-g.conf" 10.2.0.10 65030 10.2.0.1

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "r 10.0.0.1" "b 10.1.0.1" "g 10.2.0.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-r bird -f -c "$RUNDIR/bird-r.conf" -s "$RUNDIR/bird-r.ctl" >"$RUNDIR/bird-r.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
innns $T-g bird -f -c "$RUNDIR/bird-g.conf" -s "$RUNDIR/bird-g.ctl" >"$RUNDIR/bird-g.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
tbl() { rc "$SOCK" show rib -table "$1" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "all three sessions establish"
for i in $(seq 1 70); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && pass "3 sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }
sleep 1.5

section "the shared prefix installs in ALL THREE tables, each via its own peer"
ok=""; for i in $(seq 1 40); do
  tbl red   | grep -qE "^203\.0\.113\.0/24.*10\.0\.0\.10" && \
  tbl blue  | grep -qE "^203\.0\.113\.0/24.*10\.1\.0\.10" && \
  tbl green | grep -qE "^203\.0\.113\.0/24.*10\.2\.0\.10" && { ok=1; break; }; sleep 0.25; done
if [ -n "$ok" ]; then pass "203.0.113.0/24 in red via .0.10, blue via .1.10, green via .2.10"; else
  fail "not installed in all three tables"; for t in red blue green; do tbl $t|grep 203|sed "s/^/  $t: /"; done; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
