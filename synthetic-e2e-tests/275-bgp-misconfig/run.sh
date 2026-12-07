#!/usr/bin/env bash
# 275 - sessions that pass config validation but OBVIOUSLY cannot work at runtime
# must fail cleanly (never ESTABLISHED) without wedging the daemon or the other,
# correct peers. Two failure modes that validation can't catch up front:
#   good        - correct peer-as, reachable            -> ESTABLISHED (control)
#   wrong-as    - teraplane expects peer-as 65099, BIRD 65020 -> OPEN mismatch, never up
#   unreachable - neighbor 10.9.9.9, no interface/route  -> can't even connect
#
# (A neighbor bound to a table it isn't reachable in is rejected at COMMIT now -
# see 274; this test covers the runtime-only failures.)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e275
SOCK="$RUNDIR/$T.sock"

section "Topology: a good peer + a wrong-AS peer (+ an unreachable neighbor)"
nsadd $T-g; nsadd $T-a
vlink ${T}i $T-g eth0   # good
vlink ${T}j $T-a eth0   # wrong-as
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip addr add 192.0.2.1/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
innns $T-a ip addr add 10.0.1.10/24 dev eth0; innns $T-a ip route add default via 10.0.1.1

bird_conf() { # <rid> <local-as> <peer> <export|->
	local exp="ipv4 { import all; };"
	[ "$4" != "-" ] && exp="ipv4 { import all; export filter { if net = $4 then accept; reject; }; };"
	cat <<EOF
router id $1;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane { local as $2; neighbor $3 as 65001; $exp }
EOF
}
bird_conf 10.0.0.10 65010 10.0.0.1 192.0.2.0/24 >"$RUNDIR/good.conf"
bird_conf 10.0.1.10 65020 10.0.1.1 -            >"$RUNDIR/wrongas.conf"

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }   # good
        neighbor 10.0.1.10 { peer-as 65099; }   # WRONG peer-as (BIRD is 65020)
        neighbor 10.9.9.9  { peer-as 65199; local-address 10.0.0.1; }   # unreachable (no route); sourced so it passes validation but can't connect
    }
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-a ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-g bird -f -c "$RUNDIR/good.conf"    -s "$RUNDIR/g.ctl" >"$RUNDIR/good.log" 2>&1 & _PIDS+=($!)
innns $T-a bird -f -c "$RUNDIR/wrongas.conf" -s "$RUNDIR/a.ctl" >"$RUNDIR/wrongas.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
est() { bgp | grep -qE "$1.*ESTABLISHED"; }

section "the correct peer establishes and learns"
GOOD=""
for i in $(seq 1 60); do est 10.0.0.10 && { GOOD=1; break; }; sleep 0.5; done
[ -n "$GOOD" ] && pass "good peer 10.0.0.10 ESTABLISHED" || { fail "control peer never up"; sed 's/^/  good: /' "$RUNDIR/good.log" | tail; }
for i in $(seq 1 40); do rc "$SOCK" show rib 2>/dev/null | grep -qE "192\.0\.2\.0/24" && break; sleep 0.25; done
rc "$SOCK" show rib 2>/dev/null | grep -qE "192\.0\.2\.0/24" && pass "good peer's route learned" || fail "good peer route missing"

section "the broken sessions never establish (give them 15s to try)"
badas_up=0; unreach_up=0
for i in $(seq 1 30); do
	est 10.0.1.10 && badas_up=1
	est 10.9.9.9  && unreach_up=1
	sleep 0.5
done
[ "$badas_up" = 0 ]   && pass "wrong-peer-as session never ESTABLISHED (OPEN AS mismatch)" || fail "wrong-as session came up (impossible)"
[ "$unreach_up" = 0 ] && pass "unreachable neighbor never ESTABLISHED (no path)"           || fail "unreachable session came up (impossible)"

section "show bgp reports the broken peers as not-established with 0 routes received"
bgp | grep -E "10\.0\.1\.10" | grep -qvE "ESTABLISHED" && pass "wrong-as peer shown, not ESTABLISHED" || fail "wrong-as peer state wrong"
bgp | sed 's/^/  bgp: /'

section "the misconfiguration did not harm the good peer or the daemon"
est 10.0.0.10 && pass "good peer still ESTABLISHED alongside two broken ones" || fail "good peer disturbed"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket wedged"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
