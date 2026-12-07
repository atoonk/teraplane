#!/usr/bin/env bash
# 333 - the host stack auto-enables whenever the config needs it. BGP rides the
# userspace host stack, but you should not have to remember a -host-stack flag:
#   (A) boot with a bgp block, NO flag/env  -> the stack comes up, BGP establishes.
#   (B) boot WITHOUT bgp, then add it via config-load + commit -> the stack comes
#       up live on the commit, BGP establishes, no restart.
#   (C) -no-host-stack forces it off -> a bgp block is present but BGP never starts.
# Plus a security property: the AUTO path binds NO demo listeners (:7777 echo / :80
# http). Those only appear with the explicit -host-stack flag.
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e333h

# a BIRD eBGP peer that announces one prefix
bird_peer() { # <ns> <teraplane-ip> <peer-ip> <prefix>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $3;
protocol device { }
protocol static { ipv4; route $4 blackhole; }
protocol bgp teraplane { local as 65010; neighbor $2 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}

teraplane_bgp_conf() { # <hostname> <iface> <ip/len> <bgp-block-or-empty>
	cat <<EOF
system { hostname $1; }
interfaces { $2 { driver afpacket; address $3; } }
routing {
    table main { }
    $4
}
EOF
}
BGPBLOCK='bgp { local-as 65001; router-id 10.0.0.1;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor PEER { peer-as 65010; import any; export any; } }'

# ---------------------------------------------------------------------------
section "A: boot WITH a bgp block and NO -host-stack flag -> auto-enabled"
nsadd $T-a; vlink ${T}a $T-a eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
SOCKA="$RUNDIR/a.sock"
teraplane_bgp_conf ea "${T}a" 10.0.0.1/24 "${BGPBLOCK/PEER/10.0.0.10}" >"$RUNDIR/a.conf"
# NOTE: no `export TERAPLANE_HOST_STACK=1` here -- that is the whole point.
start_teraplane "$RUNDIR/a.conf" "$SOCKA" || { fail "teraplane(A) start"; finish; exit 1; }
grep -qE "host stack up" "$RUNDIR/a.sock.log" && pass "host stack auto-enabled at boot (no flag)" || { fail "host stack not auto-enabled"; tail -3 "$RUNDIR/a.sock.log"|sed 's/^/  /'; }
grep -qE "demo-listeners=false" "$RUNDIR/a.sock.log" && pass "auto path started NO demo listeners (:7777/:80 closed)" || fail "auto path exposed demo listeners"
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
bird_peer $T-a 10.0.0.1 10.0.0.10 192.0.2.0/24
bgpa() { rc "$SOCKA" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 60); do bgpa | grep -qE "ESTABLISHED" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "BGP session ESTABLISHED with no -host-stack flag" || { fail "BGP did not come up"; bgpa|sed 's/^/  /'; }
ok=""; for i in $(seq 1 40); do rc "$SOCKA" show rib 2>/dev/null | grep -qE "192\.0\.2\.0/24" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "route learned over the auto-enabled stack" || fail "route not learned"
# the auto path must NOT be listening on the demo echo port
if innns $T-a python3 -c "import socket; socket.create_connection(('10.0.0.1',7777),timeout=1)" 2>/dev/null; then fail ":7777 echo listener is OPEN on the auto path (should be closed)"; else pass ":7777 echo listener is closed on the auto path (no stray services)"; fi

# ---------------------------------------------------------------------------
section "B: boot WITHOUT bgp, then add it via config-load + commit -> auto-enabled live"
nsadd $T-b; vlink ${T}b $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1
SOCKB="$RUNDIR/b.sock"
teraplane_bgp_conf eb "${T}b" 10.0.1.1/24 "" >"$RUNDIR/b0.conf"        # NO bgp block at boot
start_teraplane "$RUNDIR/b0.conf" "$SOCKB" || { fail "teraplane(B) start"; finish; exit 1; }
if grep -qE "host stack up" "$RUNDIR/b.sock.log"; then fail "host stack came up with no bgp block (should be off)"; else pass "host stack OFF at boot when the config has no bgp block"; fi
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
bird_peer $T-b 10.0.1.1 10.0.1.10 198.51.100.0/24
# now add BGP live
BLK_B='bgp { local-as 65001; router-id 10.0.1.1;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.1.10 { peer-as 65010; import any; export any; } }'
teraplane_bgp_conf eb "${T}b" 10.0.1.1/24 "$BLK_B" >"$RUNDIR/b1.conf"
rc "$SOCKB" config load "$RUNDIR/b1.conf" >/dev/null 2>&1 && rc "$SOCKB" commit >/dev/null 2>&1 && pass "config load + commit (adds bgp) accepted" || fail "live add of bgp rejected"
grep -qE "host stack auto-enabled|host stack up" "$RUNDIR/b.sock.log" && pass "host stack auto-enabled ON THE COMMIT (no restart)" || { fail "host stack not enabled on commit"; tail -3 "$RUNDIR/b.sock.log"|sed 's/^/  /'; }
bgpb() { rc "$SOCKB" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 60); do bgpb | grep -qE "ESTABLISHED" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "BGP session ESTABLISHED after the live add" || { fail "BGP did not come up after commit"; bgpb|sed 's/^/  /'; }

# ---------------------------------------------------------------------------
section "C: -no-host-stack forces it off even with a bgp block present"
nsadd $T-c; vlink ${T}c $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0; innns $T-c ip route add default via 10.0.2.1
SOCKC="$RUNDIR/c.sock"
teraplane_bgp_conf ec "${T}c" 10.0.2.1/24 "${BGPBLOCK/PEER/10.0.2.10}" >"$RUNDIR/c.conf"
"$TERAPLANE" -config "$RUNDIR/c.conf" -socket "$SOCKC" -state-dir "" -no-host-stack -log-level info >"$RUNDIR/c.log" 2>&1 & _PIDS+=($!)
for i in $(seq 1 40); do [ -S "$SOCKC" ] && break; sleep 0.1; done
[ -S "$SOCKC" ] && pass "teraplane(C) booted with -no-host-stack + a bgp block (did not abort)" || { fail "teraplane(C) never came up"; tail -3 "$RUNDIR/c.log"|sed 's/^/  /'; }
if grep -qE "host stack up" "$RUNDIR/c.log"; then fail "host stack came up despite -no-host-stack"; else pass "host stack stayed OFF (-no-host-stack honored)"; fi
innns $T-c ping -c1 -W1 10.0.2.1 >/dev/null 2>&1
bird_peer $T-c 10.0.2.1 10.0.2.10 203.0.113.0/24
up=0; for i in $(seq 1 20); do rc "$SOCKC" show bgp 2>/dev/null | grep -qE "ESTABLISHED" && { up=1; break; }; sleep 0.5; done
[ "$up" = 0 ] && pass "BGP never established with the host stack forced off" || fail "BGP came up despite -no-host-stack"

section "healthy"
for s in "$SOCKA" "$SOCKB" "$SOCKC"; do rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && { fail "panics on $s"; PANIC=1; }; done
[ -z "${PANIC:-}" ] && pass "no panics across all three daemons"
finish
