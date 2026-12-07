#!/usr/bin/env bash
# 319 - LOCAL_PREF must not leak to an eBGP peer. local-pref is a well-known LOCAL
# attribute: it influences our own best-path and is sent to iBGP peers, but must be
# STRIPPED when advertising to an eBGP peer (RFC 4271). teraplane learns a prefix from
# peer-A and its import filter sets local-pref 200; re-advertised to eBGP peer-C, the
# route must NOT carry local-pref 200 (peer-C sees its own default, 100). Leaking it
# would be a real interop bug.
#
#   peer-A 10.0.0.10 (eBGP AS 65011, originates 203.0.113.0/24) --e319i 10.0.0.1  teraplane
#   peer-C 10.0.1.10 (eBGP AS 65012, receiver)                  --e319j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e319
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-c; vlink ${T}j $T-c eth0
innns $T-c ip addr add 10.0.1.10/24 dev eth0
innns $T-c ip route add default via 10.0.1.1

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
        filter set-lp    { permit 0.0.0.0/0 orlonger then { local-pref 200; } }
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65011; import set-lp; }                      # A: set local-pref 200
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; export accept-all; } # C: eBGP receiver
    }
}
EOF

cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
cat >"$RUNDIR/bird-c.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-c ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-c bird -f -c "$RUNDIR/bird-c.conf" -s "$RUNDIR/bird-c.ctl" >"$RUNDIR/bird-c.log" 2>&1 & _PIDS+=($!)
C() { innns $T-c birdc -s "$RUNDIR/bird-c.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish + teraplane learns the prefix (local-pref applied to our best-path)"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "teraplane learned 203.0.113.0/24 from peer-A" || fail "route not learned"

section "peer-C (eBGP) receives it WITHOUT local-pref 200 (LOCAL attribute stripped)"
ok=""; for i in $(seq 1 40); do C show route 203.0.113.0/24 2>/dev/null | grep -qE "203\.0\.113" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer-C received 203.0.113.0/24" || { fail "peer-C did not receive it"; C show route|sed 's/^/  C: /'; }
lp="$(C show route 203.0.113.0/24 all 2>/dev/null | grep -i local_pref)"; info "peer-C local_pref:$lp"
if echo "$lp" | grep -qE "local_pref:[[:space:]]*200"; then fail "LEAK: local-pref 200 was advertised to an eBGP peer"; else pass "peer-C did NOT receive local-pref 200 (correctly stripped on eBGP)"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
