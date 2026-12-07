#!/usr/bin/env bash
# 311 - incremental announce / withdraw, validated end to end at the receiving peer.
# A source peer P1 announces prefixes to teraplane in steps (2 prefixes, then a third a
# few seconds later, then withdraws two). teraplane learns them, installs them in its RIB,
# and re-advertises to a receiving peer P2. At EACH step we validate that P2 both
# RECEIVES the expected prefixes (adj-in / BIRD route table) and INSTALLS them (its
# kernel FIB), and that teraplane's RIB matches -- catching incremental UPDATE/withdraw
# bugs in the learn -> install -> re-advertise pipeline.
#
#   P1 10.0.0.10 (AS 65011, source, reconfigured live) --e311i 10.0.0.1  teraplane
#   P2 10.0.1.10 (AS 65012, receiver, installs to kernel)--e311j 10.0.1.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e311
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-1; vlink ${T}i $T-1 eth0
innns $T-1 ip addr add 10.0.0.10/24 dev eth0
innns $T-1 ip route add default via 10.0.0.1
nsadd $T-2; vlink ${T}j $T-2 eth0
innns $T-2 ip addr add 10.0.1.10/24 dev eth0
innns $T-2 ip route add default via 10.0.1.1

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
        neighbor 10.0.1.10 { peer-as 65012; import accept-all; export accept-all; }
    }
}
EOF

# P1: source, announced set changed live via `birdc configure`.
P1_announce() { # <prefix...>
	{
		echo "router id 10.0.0.10;"
		echo "protocol device { }"
		echo "protocol static {"
		echo "    ipv4;"
		for p in "$@"; do echo "    route $p blackhole;"; done
		echo "}"
		echo "protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }"
	} >"$RUNDIR/bird-a.conf"
	innns $T-1 birdc -s "$RUNDIR/bird-a.ctl" configure >/dev/null 2>&1
}
# P2: receiver, installs learned routes into its kernel FIB.
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol bgp teraplane { local as 65012; neighbor 10.0.1.1 as 65001; ipv4 { import all; export none; }; }
EOF

P1_announce 203.0.113.0/24 198.51.100.0/24   # initial set
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-2 ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-1 bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-2 bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# P2 has <pfx> if BIRD received it AND it is in P2's kernel FIB (installed)
p2_recv() { innns $T-2 birdc -s "$RUNDIR/bird-b.ctl" show route "$1" 2>/dev/null | grep -qE "$(echo "$1"|sed 's/\./\\./g')"; }
p2_kern() { innns $T-2 ip route show "$1" 2>/dev/null | grep -qE "$(echo "$1"|sed 's/\./\\./g')"; }
teraplane_has() { rib | grep -qE "^$(echo "$1"|sed 's/\./\\./g')[[:space:]]+bgp"; }
# poll a predicate up to ~10s
wait_for() { local fn="$1" arg="$2"; for i in $(seq 1 40); do $fn "$arg" && return 0; sleep 0.25; done; return 1; }
wait_gone() { local fn="$1" arg="$2"; for i in $(seq 1 40); do $fn "$arg" || return 0; sleep 0.25; done; return 1; }

# check_present <label> <pfx> : teraplane learned + P2 received + P2 installed
check_present() {
	wait_for teraplane_has "$2" && pass "$1: teraplane RIB has $2" || { fail "$1: teraplane missing $2"; rib|grep -E "bgp"|sed 's/^/  /'; }
	wait_for p2_recv  "$2" && pass "$1: P2 received $2" || fail "$1: P2 did not receive $2"
	wait_for p2_kern  "$2" && pass "$1: P2 installed $2 in kernel FIB" || fail "$1: P2 did not install $2"
}
check_absent() {
	wait_gone teraplane_has "$2" && pass "$1: teraplane RIB no longer has $2" || { fail "$1: teraplane still has $2"; }
	wait_gone p2_recv  "$2" && pass "$1: P2 no longer receives $2" || fail "$1: P2 still has $2"
	wait_gone p2_kern  "$2" && pass "$1: P2 removed $2 from kernel FIB" || fail "$1: P2 kernel still has $2"
}

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "STEP 1: announce 2 prefixes -> both received + installed at P2"
check_present "step1" "203.0.113.0/24"
check_present "step1" "198.51.100.0/24"

section "STEP 2 (a few secs later): announce a 3rd prefix -> all 3 present"
sleep 3
P1_announce 203.0.113.0/24 198.51.100.0/24 192.0.2.0/24
check_present "step2" "192.0.2.0/24"
check_present "step2" "203.0.113.0/24"   # the originals are unaffected
check_present "step2" "198.51.100.0/24"

section "STEP 3 (a few secs later): withdraw 2 of them -> gone at P2, the 3rd remains"
sleep 3
P1_announce 192.0.2.0/24
check_absent  "step3" "203.0.113.0/24"
check_absent  "step3" "198.51.100.0/24"
check_present "step3" "192.0.2.0/24"     # the retained prefix stays received + installed

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
