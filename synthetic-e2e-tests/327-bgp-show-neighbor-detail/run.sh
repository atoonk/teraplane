#!/usr/bin/env bash
# 327 - Junos-style show commands. `show bgp` / `show bgp neighbors` list all peers;
# `show bgp neighbor <ip>` shows one peer's full session detail (state, timers,
# prefix and message counters). Also checks the -json form and that an unknown
# neighbor errors cleanly.
#
#   peer-A 10.0.0.10 (eBGP AS 65011, originates 203.0.113.0/24) --e327i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (iBGP AS 65001)                            --e327j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e327
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import accept-all; }
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; }
    }
}
EOF

cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol bgp teraplane { local as 65001; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
plain() { rc "$SOCK" "$@" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(plain show bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(plain show bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }

section "'show bgp' and 'show bgp neighbors' both list all peers"
[ "$(plain show bgp | grep -cE '10\.0\.[01]\.10')" -eq 2 ] && pass "show bgp lists both neighbors" || { fail "show bgp list wrong"; plain show bgp|sed 's/^/  /'; }
[ "$(plain show bgp neighbors | grep -cE '10\.0\.[01]\.10')" -eq 2 ] && pass "show bgp neighbors lists both" || fail "show bgp neighbors list wrong"

section "'show bgp neighbor 10.0.0.10' shows that peer's full detail"
det="$(plain show bgp neighbor 10.0.0.10)"
echo "$det" | sed 's/^/  /'
echo "$det" | grep -qE "peer:.*10\.0\.0\.10.*AS 65011.*eBGP" && pass "detail: peer line (AS + eBGP)" || fail "detail missing peer line"
echo "$det" | grep -qiE "state:.*ESTABLISHED" && pass "detail: state" || fail "detail missing state"
echo "$det" | grep -qiE "timers:.*hold.*keepalive" && pass "detail: timers" || fail "detail missing timers"
echo "$det" | grep -qiE "prefixes:.*received.*accepted.*rejected" && pass "detail: prefix counters (incl rejected)" || fail "detail missing prefix counters"
echo "$det" | grep -qiE "messages:.*received.*sent" && pass "detail: message counters" || fail "detail missing message counters"

section "detail marks an iBGP peer, supports -json, and errors on an unknown neighbor"
plain show bgp neighbor 10.0.1.10 | grep -qE "AS 65001.*iBGP" && pass "10.0.1.10 shown as iBGP" || fail "iBGP not marked"
plain show bgp neighbor 10.0.0.10 -json | grep -qE '"peerAS":[[:space:]]*65011' && pass "-json detail works" || { fail "-json detail wrong"; plain show bgp neighbor 10.0.0.10 -json | sed 's/^/  /'; }
if rc "$SOCK" show bgp neighbor 9.9.9.9 >/dev/null 2>&1; then fail "unknown neighbor did not error"; else pass "unknown neighbor errors cleanly"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
