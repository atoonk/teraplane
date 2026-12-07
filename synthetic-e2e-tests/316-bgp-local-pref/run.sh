#!/usr/bin/env bash
# 316 - local-pref set action overrides AS-path in best-path. Two peers advertise the
# same prefix: peer-A with a LONGER AS-path (would normally lose), peer-B with a
# shorter one. teraplane's import filter on peer-A sets `local-pref 200`; since local-pref
# is compared before AS-path, peer-A wins. Removing the local-pref (phase 2) lets
# peer-B win on the shorter AS-path -- proving local-pref was the deciding factor.
#
#   peer-A 10.0.0.10 (AS 65011, AS-path len 3, hosts 203.0.113.1) --e316i 10.0.0.1  teraplane
#   peer-B 10.0.1.10 (AS 65012, AS-path len 1)                    --e316j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e316
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0
innns $T-a ip addr add 203.0.113.1/32 dev eth0
innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1

apply() { # <with-localpref>
	local aimp="import accept-all"
	[ -n "$1" ] && aimp="import prefer-a"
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
        filter prefer-a  { permit 0.0.0.0/0 orlonger then { local-pref 200; } }
        neighbor 10.0.0.10 { peer-as 65011; $aimp; }
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; }
    }
}
EOF
}

# peer-A prepends twice (AS-path length 3); peer-B plain (length 1).
cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65011); bgp_path.prepend(65011); accept; } reject; }; }; }
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF

apply with-localpref
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
nh() { rib | grep -E "^203\.0\.113\.0/24[[:space:]]+bgp" | grep active | awk '{print $5}'; }
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 2; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }

section "with local-pref 200 on peer-A -> A wins despite its longer AS-path"
ok=""; for i in $(seq 1 40); do [ "$(nh)" = "10.0.0.10" ] && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 active via peer-A (10.0.0.10) on local-pref" || { fail "A did not win with local-pref"; rib|grep 203|sed 's/^/  /'; }

section "remove the local-pref -> peer-B wins on the shorter AS-path (proves it was decisive)"
reload "" no-localpref
ok=""; for i in $(seq 1 40); do [ "$(nh)" = "10.0.1.10" ] && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 now active via peer-B (10.0.1.10) on shorter AS-path" || { fail "B did not win without local-pref"; rib|grep 203|sed 's/^/  /'; }

section "restore the local-pref -> A reclaims"
reload with-localpref re-add-localpref
ok=""; for i in $(seq 1 40); do [ "$(nh)" = "10.0.0.10" ] && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "peer-A reclaimed on local-pref" || { fail "A did not reclaim"; rib|grep 203|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
