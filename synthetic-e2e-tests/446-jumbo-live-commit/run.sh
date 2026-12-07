#!/usr/bin/env bash
# 446 - Jumbo MTU and the live commit. The workers' packet buffers are sized
# from the config at start (config.PoolBufSize: 2048 / 4096 / 9344 bytes) and
# fixed for the runner's life, so a live `set mtu` may move freely UNDER the
# running tier and is refused ABOVE it with a message that says what to do
# (put it in the config file and restart). A commit that restarts the ports
# (adding an interface) rebuilds the pools from the new config and so may grow
# the tier on its own. A live raise also lifts the kernel netdev's MTU, the
# way the open does: the kernel decides what comes off the wire, so a port at
# 9000 on a netdev left at 1500 would carry nothing larger than 1500.
#
# Every rule is checked on the wire, not just in the error text: a DF ping
# either crosses or draws Frag Needed. Probes are spaced past the 20/s ICMP
# error limiter, and go through ping_df so the sender's PMTU cache never
# answers for the router.
#
#   hostA 10.0.0.2 --e446a-- Teraplane --e446b-- hostB 10.9.0.2   (hosts at 9216; the veths start at 1500)
source "$(dirname "$0")/../lib/common.sh"
T=e446
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
nsadd $T-c; vlink ${T}c $T-c eth0
innns $T-a ip link set eth0 mtu 9216; innns $T-b ip link set eth0 mtu 9216

# probe <ns> <dst> <ip-bytes> -> "crossed" | "frag-needed <mtu>" | "lost"
probe() {
	sleep 0.1
	local o; o=$(ping_df "$1" -c 2 -i 0.2 -W 1 -s $(( $3 - 28 )) "$2" 2>&1)
	if echo "$o" | grep -qE "^$(( $3 - 20 )) bytes from"; then echo crossed
	elif echo "$o" | grep -qE "Frag needed"; then echo "frag-needed $(echo "$o" | grep -oE "mtu = [0-9]+" | grep -oE "[0-9]+" | head -1)"
	else echo lost; fi
}
netdev_mtu() { ip -o link show "$1" 2>/dev/null | sed -n 's/.* mtu \([0-9]*\) .*/\1/p'; }
edit() { local kv; for kv in "$@"; do rc "$SOCK" set $kv >/dev/null 2>&1 || return 1; done; rc "$SOCK" commit; }

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
sleep 0.5

section "started at 1500: the pool is the 2048-byte tier and 9000 is refused live"
r=$(probe $T-a 10.9.0.2 1500); [ "$r" = crossed ] && pass "1500-byte DF ping crosses" || fail "1500 at mtu 1500: $r"
r=$(probe $T-a 10.9.0.2 1504); [ "$r" = "frag-needed 1500" ] && pass "1504-byte DF ping draws Frag Needed mtu 1500" || fail "1504 at mtu 1500: $r"
rc "$SOCK" set interfaces ${T}a mtu 9000 >/dev/null 2>&1; rc "$SOCK" set interfaces ${T}b mtu 9000 >/dev/null 2>&1
o=$(rc "$SOCK" commit 2>&1); rcv=$?
[ $rcv -ne 0 ] && pass "commit of mtu 9000 refused (exit $rcv)" || fail "commit at mtu 9000 was accepted on a 2048-byte pool"
echo "$o" | grep -qE "9000 is above the 1966 the running dataplane's 2048-byte packet buffers carry" && pass "the message names the running tier: '$(echo "$o" | grep -oE "9000 is above.*carry")'" || { fail "unexpected message"; echo "$o" | sed 's/^/  /'; }
echo "$o" | grep -qE "put the larger mtu in the config file and restart teraplane" && pass "...and says what to do (config file + restart)" || fail "no remedy in the message"
rc "$SOCK" show config 2>/dev/null | grep -q "mtu 9000" && fail "running config took mtu 9000" || pass "running config unchanged (no mtu 9000)"
r=$(probe $T-a 10.9.0.2 1504); [ "$r" = "frag-needed 1500" ] && pass "still Frag Needed 1500 on the wire" || fail "after the refused commit: $r"
expect_ok "discard the candidate" rc "$SOCK" discard

section "under the tier a live mtu change applies, netdev included: 1966 is the 2048-byte pool's ceiling"
[ "$(netdev_mtu ${T}a)" = 1500 ] && pass "the ${T}a netdev is still at 1500" || fail "${T}a netdev mtu $(netdev_mtu ${T}a)"
edit "interfaces ${T}a mtu 1966" "interfaces ${T}b mtu 1966" >/dev/null 2>&1 && pass "set mtu 1966 (the ceiling itself) commits live" || fail "mtu 1966 refused"
[ "$(netdev_mtu ${T}a)" = 1966 ] && [ "$(netdev_mtu ${T}b)" = 1966 ] && pass "both netdevs raised to 1966 by the live commit (the kernel decides what comes off the wire)" || fail "netdev mtu after the live commit: ${T}a=$(netdev_mtu ${T}a) ${T}b=$(netdev_mtu ${T}b)"
r=$(probe $T-a 10.9.0.2 1966); [ "$r" = crossed ] && pass "1966-byte DF ping crosses" || fail "1966 at mtu 1966: $r"
r=$(probe $T-a 10.9.0.2 1970); [ "$r" = "frag-needed 1966" ] && pass "1970-byte DF ping draws Frag Needed mtu 1966" || fail "1970 at mtu 1966: $r"
edit "interfaces ${T}a mtu 1967" >/dev/null 2>&1 && fail "mtu 1967 (one past the tier) was accepted" || pass "set mtu 1967 (one past the tier) is refused"
rc "$SOCK" discard >/dev/null 2>&1

section "a port-restart commit rebuilds the pools from the new config and may grow the tier"
# Adding an interface restarts the ports; the runner comes back with buffers
# sized from the committed config, so the same mtu 9000 that was refused live
# is accepted here -- and carries a jumbo.
o=$(edit "interfaces ${T}c driver afpacket" "interfaces ${T}c address 10.7.0.1/24" "interfaces ${T}a mtu 9000" "interfaces ${T}b mtu 9000" 2>&1) && pass "commit (new interface + mtu 9000) accepted: port restart" || { fail "port-restart commit refused"; echo "$o" | sed 's/^/  /'; }
sleep 1
[ "$(netdev_mtu ${T}a)" = 9000 ] && pass "${T}a netdev raised to 9000 at the reopen" || fail "${T}a netdev mtu $(netdev_mtu ${T}a)"
r=$(probe $T-a 10.9.0.2 9000); [ "$r" = crossed ] && pass "9000-byte DF ping crosses after the port-restart commit" || fail "after the restart commit: $r"
r=$(probe $T-b 10.0.0.2 9000); [ "$r" = crossed ] && pass "...and in the other direction" || fail "reverse after the restart commit: $r"
r=$(probe $T-a 10.9.0.2 9004); [ "$r" = "frag-needed 9000" ] && pass "9004-byte DF ping draws Frag Needed mtu 9000" || fail "9004 at mtu 9000: $r"

section "started at 9000: live mtu edits move freely under the 9344-byte tier"
kill -TERM "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; sleep 0.3
[ "$(netdev_mtu ${T}a)" = 1500 ] && pass "teraplane's exit restored the ${T}a netdev to 1500" || fail "${T}a netdev after exit: $(netdev_mtu ${T}a)"
cat >"$RUNDIR/teraplane2.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; mtu 9000; }
    ${T}b { driver afpacket; address 10.9.0.1/24; mtu 9000; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane2.conf" "$SOCK" || { fail "teraplane restart at mtu 9000"; finish; exit 1; }
sleep 0.5
r=$(probe $T-a 10.9.0.2 9000); [ "$r" = crossed ] && pass "config file at mtu 9000 + restart: 9000-byte DF ping crosses" || fail "at mtu 9000 from the config: $r"
edit "interfaces ${T}b mtu 1500" >/dev/null 2>&1 && pass "set mtu 1500 on the egress port commits live (shrinking is always fine)" || fail "shrink refused"
r=$(probe $T-a 10.9.0.2 1504); [ "$r" = "frag-needed 1500" ] && pass "Frag Needed mtu 1500 on the wire right after the commit" || fail "after shrinking: $r"
edit "interfaces ${T}b mtu 9216" "interfaces ${T}a mtu 9216" >/dev/null 2>&1 && pass "set mtu 9216 (MaxMTU) commits live on the jumbo tier" || fail "mtu 9216 refused"
r=$(probe $T-a 10.9.0.2 9216); [ "$r" = crossed ] && pass "9216-byte DF ping crosses at mtu 9216" || fail "9216 at mtu 9216: $r"
edit "interfaces ${T}a mtu 9217" >/dev/null 2>&1 && fail "mtu 9217 was accepted" || pass "set mtu 9217 is refused by validation (above MaxMTU)"
rc "$SOCK" discard >/dev/null 2>&1
edit "interfaces ${T}a mtu 9000" "interfaces ${T}b mtu 9000" >/dev/null 2>&1 && pass "back to mtu 9000 live" || fail "mtu 9000 refused on the jumbo tier"
r=$(probe $T-b 10.0.0.2 9000); [ "$r" = crossed ] && pass "9000-byte DF ping crosses at mtu 9000" || fail "back at 9000: $r"

section "healthy"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "no oversize/drop counters on the ports" || fail "port counters"
import json, os, sys
d = json.loads(os.environ["ST"]); ifs = d.get("result", d) if isinstance(d, dict) else d
bad = 0
for i in ifs:
    if not i["name"].startswith("e446"): continue
    print(f"  {i['name']}: mtu={i.get('mtu')} rx={i.get('rxPackets',0)} tx={i.get('txPackets',0)} rxOversize={i.get('rxOversize',0)} txOversize={i.get('txOversize',0)} txDrops={i.get('txDrops',0)}")
    if i.get("rxOversize",0) or i.get("txOversize",0) or i.get("txDrops",0): bad += 1
sys.exit(1 if bad else 0)
PY
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
