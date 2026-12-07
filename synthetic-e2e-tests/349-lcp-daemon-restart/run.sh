#!/usr/bin/env bash
# 349 - break it: the daemon crashes and comes back. A routing daemon (BIRD)
# restarting is routine (config reload, crash, upgrade). When it dies, its routes
# go stale in the kernel and eventually vanish; when it returns it re-dumps the
# table. Teraplane's LCP (ListExisting resync on each netlink (re)subscribe is NOT
# involved here -- the listener is long-lived -- so this tests that live add/del
# across a daemon lifecycle converges correctly and forwarding recovers).
#   host 10.0.0.2 (BIRD, 203.0.113.0/24) --e349a[linux-cp]-- Teraplane --e349b-- sink 10.0.1.2
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
T=e349
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"

section "Topology + BIRD on the TAP announcing 203.0.113.0/24"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0
innns $T-a ip addr add 203.0.113.5/32 dev eth0; innns $T-a ip route add 10.0.1.0/24 via 10.0.0.1
nsadd $T-h; vlink ${T}b $T-h eth0; innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
ip link set ${T}a arp off 2>/dev/null; sysctl -qw net.ipv4.conf.${T}a.rp_filter=1 2>/dev/null
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done

cat >"$RUNDIR/bird-us.conf" <<EOF
router id 10.0.0.1;
protocol device { }
protocol direct { ipv4; interface "$TAPA"; }
protocol kernel { ipv4 { import none; export where source != RTS_DEVICE; }; }
protocol bgp pa { local as 65001; neighbor 10.0.0.2 as 65010; ipv4 { import all; export all; }; }
EOF
start_us() { bird -f -c "$RUNDIR/bird-us.conf" -s "$RUNDIR/bird-us.ctl" >>"$RUNDIR/bird-us.log" 2>&1 & echo $!; }
US=$(start_us); _PIDS+=($US)
cat >"$RUNDIR/bird-p.conf" <<EOF
router id 10.0.0.2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as 65010; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
innns $T-a bird -f -c "$RUNDIR/bird-p.conf" -s "$RUNDIR/bird-p.ctl" >"$RUNDIR/bird-p.log" 2>&1 & _PIDS+=($!)

rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
section "route learned + forwards (baseline)"
ok=""; for i in $(seq 1 60); do rib | grep -qE "^203\.0\.113\.0/24 .*lcp" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "203.0.113.0/24 learned via LCP" || { fail "baseline route missing"; rib|sed 's/^/  /'; }
o=$(innns $T-h ping -c2 -W2 203.0.113.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "baseline forwarding works" || fail "baseline forwarding failed"

section "restart our BIRD (SIGTERM): on clean shutdown it withdraws its routes"
# NOTE: a -9 kill would leave the routes in the KERNEL (Linux keeps a dead process's
# routes), and Teraplane faithfully mirrors the kernel -- so a stale route there is
# correct, not a bug. An operator restart (SIGTERM) makes BIRD withdraw cleanly.
kill -TERM $US 2>/dev/null
gone=""; for i in $(seq 1 60); do rib | grep -qE "^203\.0\.113\.0/24" || { gone=1; break; }; sleep 0.5; done
[ -n "$gone" ] && pass "route withdrawn from Teraplane after a clean daemon shutdown (RTM_DELROUTE imported)" || { fail "route lingered after clean shutdown"; rib|grep -E '203\.0\.113'|sed 's/^/  /'; }

section "RESTART BIRD: it re-establishes and re-dumps; the route comes back"
US=$(start_us); _PIDS+=($US)
ok=""; for i in $(seq 1 80); do rib | grep -qE "^203\.0\.113\.0/24 .*lcp" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "route re-learned after the daemon restarted (netlink re-import)" || { fail "route did not return after restart"; birdc -s "$RUNDIR/bird-us.ctl" show protocols 2>/dev/null|sed 's/^/  /'; rib|sed 's/^/  /'; }
o=$(innns $T-h ping -c3 -W2 203.0.113.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "forwarding recovered after the restart" || fail "forwarding did not recover"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
