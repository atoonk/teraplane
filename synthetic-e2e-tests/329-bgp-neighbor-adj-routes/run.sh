#!/usr/bin/env bash
# 329 - Junos-style per-peer route views. `show bgp neighbor <ip> received` is the
# peer's adj-rib-in (what it sent us, PRE import policy); `show bgp neighbor <ip>
# advertised` is the adj-rib-out (what we advertise to it, POST export policy). A
# peer-A sends two prefixes; teraplane re-advertises to peer-C. When teraplane's import filter
# then denies one, `received` from A still shows both (pre-policy), but `advertised`
# to C drops to one -- exactly the Junos receive/advertising-protocol distinction.
#
#   peer-A 10.0.0.10 (AS 65011): 203.0.113.0/24, 198.51.100.0/24 --e329i 10.0.0.1  teraplane
#   peer-C 10.0.1.10 (AS 65012, receiver)                        --e329j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e329
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-c; vlink ${T}j $T-c eth0
innns $T-c ip addr add 10.0.1.10/24 dev eth0
innns $T-c ip route add default via 10.0.1.1

apply() { # <A-import-filter>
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
        filter no-198     { deny 198.51.100.0/24; permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import $1; }
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; export accept-all; }
    }
}
EOF
}

cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
cat >"$RUNDIR/bird-c.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

apply accept-all
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-c bird -f -c "$RUNDIR/bird-c.conf" -s "$RUNDIR/bird-c.ctl" >"$RUNDIR/bird-c.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
recv() { rc "$SOCK" show bgp neighbor "$1" received 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
adv()  { rc "$SOCK" show bgp neighbor "$1" advertised 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }

section "both sessions establish + routes propagate"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
for i in $(seq 1 40); do [ "$(recv 10.0.0.10 | grep -cE '/24')" -ge 2 ] && break; sleep 0.25; done

section "'show bgp neighbor 10.0.0.10 received' shows the peer's adj-rib-in (both prefixes)"
r="$(recv 10.0.0.10)"; echo "$r" | sed 's/^/  /'
echo "$r" | grep -qE "^203\.0\.113\.0/24" && echo "$r" | grep -qE "^198\.51\.100\.0/24" && pass "received lists both prefixes from peer-A" || fail "received view wrong"
echo "$r" | grep -E "^203\.0\.113\.0/24" | grep -qE "65011" && pass "received shows the AS-path (65011)" || fail "received AS-path missing"

section "'show bgp neighbor 10.0.1.10 advertised' shows the adj-rib-out (re-advertised, our AS prepended)"
a="$(adv 10.0.1.10)"; echo "$a" | sed 's/^/  /'
echo "$a" | grep -qE "^203\.0\.113\.0/24" && echo "$a" | grep -qE "^198\.51\.100\.0/24" && pass "advertised lists both prefixes to peer-C" || fail "advertised view wrong"
echo "$a" | grep -E "^203\.0\.113\.0/24" | grep -qE "65001[[:space:]]+65011" && pass "advertised shows our AS prepended (65001 65011)" || fail "advertised AS-path wrong"

section "deny 198.51.100.0/24 on import: received (pre-policy) unchanged, advertised (post-policy) drops it"
reload no-198 deny-198
sleep 1
recv 10.0.0.10 | grep -qE "^198\.51\.100\.0/24" && pass "received STILL shows 198.51.100.0/24 (adj-in is pre-policy)" || { fail "received wrongly dropped the denied prefix"; recv 10.0.0.10|sed 's/^/  /'; }
if adv 10.0.1.10 | grep -qE "^198\.51\.100\.0/24"; then fail "advertised still has the denied prefix"; else pass "advertised NO LONGER has 198.51.100.0/24 (denied, not in Loc-RIB)"; fi
adv 10.0.1.10 | grep -qE "^203\.0\.113\.0/24" && pass "advertised still has 203.0.113.0/24" || fail "203 wrongly dropped"

section "-json works"
rc "$SOCK" show bgp neighbor 10.0.0.10 received -json 2>/dev/null | grep -qE '"direction":[[:space:]]*"received"' && pass "-json received works" || fail "-json wrong"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
