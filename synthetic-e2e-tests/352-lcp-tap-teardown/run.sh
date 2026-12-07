#!/usr/bin/env bash
# 352 - operational safety: the Linux twin is torn down out from under the daemon.
# Teraplane creates and owns the twin, but it lives in the shared Linux kernel where
# an operator (or a script) could bring it down or delete it by hand. Since the whole
# router is ONE process, a mishandled teardown must not take it down: no crash, no
# busy-loop on the now-dead TAP fd, and no unbounded buffering of punted control frames
# that would leak memory. Losing that interface's control plane is fine and expected;
# destabilising the process is not.
#
#   host 10.0.0.2 --e352i[linux-cp]-- Teraplane --tap--> lcp-e352i (kernel), then: down, delete, flood
source "$(dirname "$0")/../lib/common.sh"
T=e352
SOCK="$RUNDIR/$T.sock"
TAP="lcp-${T}i"

section "Topology + a working twin (ping the router through it)"
nsadd $T-h; vlink ${T}i $T-h eth0; innns $T-h ip addr add 10.0.0.2/24 dev eth0
ip link set ${T}i arp off 2>/dev/null
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; linux-cp on; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
GPID=${_PIDS[-1]}
for i in $(seq 1 40); do ip link show "$TAP" >/dev/null 2>&1 && break; sleep 0.1; done

cpu()  { awk '{print $14+$15}' /proc/$GPID/stat 2>/dev/null; }    # utime+stime, clock ticks
rss()  { awk '/VmRSS/{print $2}' /proc/$GPID/status 2>/dev/null; }  # kB
# busy() PASS/FAIL: CPU over <win>s must stay under 60% of one core (a spin-loop would peg ~100%).
busy() { local a=$(cpu); sleep "$1"; local b=$(cpu); local d=$((b-a)); local cap=$(( $1 * 60 ));
         [ "$d" -lt "$cap" ] && pass "$2 (CPU ${d} ticks / ${1}s, under ${cap})" || fail "$2 SPIN: ${d} ticks / ${1}s (>= ${cap})"; }
alive() { kill -0 $GPID 2>/dev/null && [ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ]; }
flood_router() { innns $T-h ping -c 500 -i 0.002 -W1 10.0.0.1 >/dev/null 2>&1 || true; }  # ~1s of control-plane punts

innns $T-h ping -c2 -W2 10.0.0.1 >"$RUNDIR/base.out" 2>&1
grep -qE " 0% packet loss| 2 received" "$RUNDIR/base.out" && pass "baseline: host pings the router via the twin" || fail "baseline ping failed"
RSS0=$(rss); info "baseline RSS=${RSS0} kB"

section "bring the twin DOWN, then flood control traffic at the router"
ip link set "$TAP" down
busy 3 "no spin-loop after the twin goes down"
flood_router   # 500 pings to the router IP: every one would be punted, but the twin is down
busy 3 "no spin-loop while flooding punts at a down twin"
alive && pass "daemon alive + management responsive after down+flood" || fail "daemon wedged after down+flood"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panicked on down+flood"; else pass "no panic on down+flood"; fi
RSS1=$(rss); info "RSS after down+flood=${RSS1} kB"

section "DELETE the twin, then flood again"
ip link del "$TAP" 2>/dev/null
ip link show "$TAP" >/dev/null 2>&1 && fail "twin still present after delete" || pass "twin removed from the Linux kernel"
busy 3 "no spin-loop after the twin is deleted"
flood_router   # punts now target an interface whose twin fd is dead
busy 3 "no spin-loop while flooding punts at a deleted twin"
alive && pass "daemon alive + management responsive after delete+flood" || fail "daemon wedged after delete+flood"
[ -n "$(rc "$SOCK" show linux-cp 2>/dev/null)" ] && pass "show linux-cp still answers" || fail "show linux-cp wedged"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panicked on delete+flood"; else pass "no panic on delete+flood"; fi

section "memory stayed bounded (no unbounded buffering of undeliverable punts)"
RSS2=$(rss); info "final RSS=${RSS2} kB (baseline ${RSS0} kB)"
# A leak from buffering 64KB frames per undeliverable punt would balloon RSS; it must
# stay well bounded. Allow generous headroom (3x baseline or 80 MB) to avoid flakiness.
cap=$(( RSS0 * 3 )); [ "$cap" -lt 81920 ] && cap=81920
[ "${RSS2:-0}" -lt "$cap" ] && pass "RSS bounded after two floods at a dead twin (${RSS2} kB < ${cap} kB)" || fail "RSS ballooned: ${RSS2} kB (cap ${cap} kB)"

section "healthy + transit-side unaffected"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
kill -0 $GPID 2>/dev/null && pass "teraplane process is still alive at the end" || fail "teraplane died"
finish
