#!/usr/bin/env bash
# 269 - BGP reconcile on commit. A committed change to the routing { bgp { } }
# block takes effect LIVE, with no daemon restart: neighbors can be added and
# removed, and the whole block enabled/disabled, while the speaker keeps running.
# We prove it by peering with two BIRD speakers on separate interfaces, then
# driving `config load` + `commit` to add the 2nd neighbor, remove the 1st,
# change local-as (which restarts just the speaker, dropping the session), and
# finally remove the block entirely. The daemon PID never changes.
#
#   BIRD1 10.0.0.10 (192.0.2.1)   --veth-- e269i 10.0.0.1  (teraplane + GoBGP)
#   BIRD2 10.0.1.10 (198.51.100.1)--veth-- e269j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e269
SOCK="$RUNDIR/$T.sock"

section "Topology: two BIRD peers on two interfaces"
nsadd $T-r1
nsadd $T-r2
vlink ${T}i $T-r1 eth0
vlink ${T}j $T-r2 eth0
innns $T-r1 ip addr add 10.0.0.10/24 dev eth0
innns $T-r1 ip addr add 192.0.2.1/24 dev eth0
innns $T-r1 ip route add default via 10.0.0.1
innns $T-r2 ip addr add 10.0.1.10/24 dev eth0
innns $T-r2 ip addr add 198.51.100.1/24 dev eth0
innns $T-r2 ip route add default via 10.0.1.1

# BIRD configs: each advertises its own connected /24 with next-hop self.
bird_conf() { # <router-id> <local-as> <peer-ip> <prefix>
	cat <<EOF
router id $1;
log stderr all;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as $2;
    neighbor $3 as 65001;
    ipv4 { import all; export filter { if net = $4 then accept; reject; }; };
}
EOF
}
bird_conf 10.0.0.10 65010 10.0.0.1 192.0.2.0/24    >"$RUNDIR/bird1.conf"
bird_conf 10.0.1.10 65020 10.0.1.1 198.51.100.0/24 >"$RUNDIR/bird2.conf"

# Full teraplane config with a parameterized neighbor set. $1 = extra neighbor lines,
# $2 = local-as (default 65001).
teraplane_conf() { # <neighbor-block> [local-as]
	local nbrs="$1" las="${2:-65001}"
	cat <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as $las;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
$nbrs
    }
}
EOF
}
# Start with ONLY neighbor r1.
teraplane_conf "        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }" >"$RUNDIR/teraplane.conf"

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
DPID="${_PIDS[-1]}"   # the teraplane pid, to prove it never restarts
innns $T-r1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r2 ping -c1 -W1 10.0.1.1 >/dev/null 2>&1

innns $T-r1 bird -f -c "$RUNDIR/bird1.conf" -s "$RUNDIR/bird1.ctl" >"$RUNDIR/bird1.log" 2>&1 &
_PIDS+=($!)
innns $T-r2 bird -f -c "$RUNDIR/bird2.conf" -s "$RUNDIR/bird2.ctl" >"$RUNDIR/bird2.log" 2>&1 &
_PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# wait_est <peer-ip> : poll up to 60x0.5s for ESTABLISHED
wait_est() { for i in $(seq 1 60); do bgp | grep -qE "$1.*ESTABLISHED" && return 0; sleep 0.5; done; return 1; }
# wait_rib <regex-present:1|0> <prefix>
wait_gone() { for i in $(seq 1 40); do rib | grep -qE "$1" || return 0; sleep 0.25; done; return 1; }
wait_have() { for i in $(seq 1 40); do rib | grep -qE "$1" && return 0; sleep 0.25; done; return 1; }
alive() { kill -0 "$DPID" 2>/dev/null && [ "$DPID" = "${_PIDS_TERAPLANE:-$DPID}" ]; }

section "baseline: only neighbor r1 is up and its route learned"
wait_est 10.0.0.10 && pass "r1 (10.0.0.10) ESTABLISHED" || { fail "r1 never established"; sed 's/^/  b1: /' "$RUNDIR/bird1.log" | tail; }
wait_have "^192\.0\.2\.0/24[[:space:]]+bgp" && pass "192.0.2.0/24 learned from r1" || fail "r1 route not learned"

section "ADD neighbor r2 live (imperative set + commit) - no restart"
expect_ok "set routing bgp neighbor r2 peer-as" rc "$SOCK" set routing bgp neighbor 10.0.1.10 peer-as 65020
expect_ok "set routing bgp neighbor r2 import" rc "$SOCK" set routing bgp neighbor 10.0.1.10 import accept-all
expect_ok "commit" rc "$SOCK" commit -comment add-r2
kill -0 "$DPID" 2>/dev/null && pass "daemon PID $DPID unchanged (reconcile was live, not a restart)" || fail "daemon restarted"
wait_est 10.0.1.10 && pass "r2 (10.0.1.10) ESTABLISHED after live add" || fail "r2 never established"
wait_have "^198\.51\.100\.0/24[[:space:]]+bgp" && pass "198.51.100.0/24 learned from r2" || fail "r2 route not learned"
bgp | grep -qE "10\.0\.0\.10.*ESTABLISHED" && pass "r1 still up alongside r2" || fail "r1 dropped when r2 added"

section "REMOVE neighbor r1 live - its session drops and its route withdraws"
teraplane_conf "        neighbor 10.0.1.10 { peer-as 65020; import accept-all; }" >"$RUNDIR/teraplane.conf"
expect_ok "config load (removes r1)" rc "$SOCK" config load "$RUNDIR/teraplane.conf"
expect_ok "commit" rc "$SOCK" commit -comment del-r1
kill -0 "$DPID" 2>/dev/null && pass "daemon PID still unchanged" || fail "daemon restarted"
if for i in $(seq 1 40); do bgp | grep -qE "10\.0\.0\.10" || break; sleep 0.25; done; bgp | grep -qE "10\.0\.0\.10"; then
	fail "r1 still present in show bgp after removal"
else
	pass "r1 removed from show bgp"
fi
wait_gone "^192\.0\.2\.0/24[[:space:]]+bgp" && pass "192.0.2.0/24 withdrawn from the RIB" || fail "r1 route lingered"
bgp | grep -qE "10\.0\.1\.10.*ESTABLISHED" && pass "r2 still up" || fail "r2 dropped when r1 removed"

section "CHANGE local-as live - restarts just the speaker (session flaps)"
teraplane_conf "        neighbor 10.0.1.10 { peer-as 65020; import accept-all; }" 65099 >"$RUNDIR/teraplane.conf"
expect_ok "config load (local-as 65001->65099)" rc "$SOCK" config load "$RUNDIR/teraplane.conf"
expect_ok "commit" rc "$SOCK" commit -comment change-as
kill -0 "$DPID" 2>/dev/null && pass "daemon PID still unchanged (speaker restart is in-process)" || fail "daemon restarted"
# BIRD2 still expects peer-as 65001, so the re-opened session cannot establish.
if for i in $(seq 1 30); do bgp | grep -qE "10\.0\.1\.10.*ESTABLISHED" || break; sleep 0.5; done; bgp | grep -qE "10\.0\.1\.10.*ESTABLISHED"; then
	fail "session still ESTABLISHED after local-as change (speaker did not restart)"
else
	pass "session dropped after local-as change (speaker restarted with the new AS)"
fi

section "DISABLE bgp live - block removed, speaker stops, RIB source gone"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
expect_ok "config load (no bgp block)" rc "$SOCK" config load "$RUNDIR/teraplane.conf"
expect_ok "commit" rc "$SOCK" commit -comment disable-bgp
kill -0 "$DPID" 2>/dev/null && pass "daemon PID still unchanged" || fail "daemon restarted"
if bgp | grep -qiE "not configured"; then pass "show bgp reports not configured"; else fail "show bgp still shows a speaker: $(bgp)"; fi
wait_gone "[[:space:]]bgp[[:space:]]" && pass "no bgp-sourced routes remain in the RIB" || fail "bgp routes lingered after disable"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
