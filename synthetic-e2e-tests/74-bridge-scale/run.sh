#!/usr/bin/env bash
# 74 — a larger bridge domain: six members on one L2 segment. Every station reaches every
# other (full mesh), the MAC table learns all six, a broadcast floods to all members, and
# a host on a NON-member port cannot L2-reach the domain. Scenario 17 used three members;
# this stresses learning + flooding at a wider fan-out.
#
#   h1..h6 (10.0.0.1..6) ─ e74p1..p6  bridge-domain bd ;  outsider on a routed port
source "$(dirname "$0")/../lib/common.sh"
T=e74
SOCK="$RUNDIR/$T.sock"

section "Topology (6-member bridge + one outsider)"
IFACES=""
for i in 1 2 3 4 5 6; do
	nsadd $T-h$i; vlink ${T}p$i $T-h$i eth0
	innns $T-h$i ip addr add 10.0.0.$i/24 dev eth0
	IFACES="$IFACES    ${T}p$i { driver afpacket; bridge-domain bd; }
"
done
nsadd $T-out; vlink ${T}o $T-out eth0
innns $T-out ip addr add 10.0.0.99/24 dev eth0

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
$IFACES    ${T}o { driver afpacket; address 10.1.0.1/24; }
}
bridge-domains { bd { } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "full-mesh L2 reachability across all six members"
ok=0; tot=0
for j in 2 3 4 5 6; do tot=$((tot+1)); _ping $T-h1 "" 10.0.0.$j >/dev/null 2>&1 && ok=$((ok+1)); done
_ping $T-h3 "" 10.0.0.6 >/dev/null 2>&1 && { ok=$((ok+1)); tot=$((tot+1)); } || tot=$((tot+1))
_ping $T-h5 "" 10.0.0.2 >/dev/null 2>&1 && { ok=$((ok+1)); tot=$((tot+1)); } || tot=$((tot+1))
info "reachable member pairs: $ok/$tot"
[ "$ok" -eq "$tot" ] && pass "every tested member pair is L2-reachable ($ok/$tot)" || fail "some pairs unreachable ($ok/$tot)"

section "the MAC table learned all six stations"
miss=0
for i in 1 2 3 4 5 6; do
	m=$(innns $T-h$i cat /sys/class/net/eth0/address)
	rc "$SOCK" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qiE "$m|$(echo $m|tr a-z A-Z)" || miss=$((miss+1))
done
[ "$miss" -eq 0 ] && pass "all six MACs are in the bridge MAC table" || fail "$miss station(s) missing from the MAC table"
expect_show "the domain lists six members" "$SOCK" "${T}p6" -- show bridge-domains

section "a broadcast floods to every member"
declare -a BP
for i in 2 3 4 5 6; do
	ip netns exec $T-h$i tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/f$i.pcap" arp >/dev/null 2>&1 & BP[$i]=$!; _PIDS+=("${BP[$i]}")
done
sleep 0.5
innns $T-h1 python3 -c "from scapy.all import Ether,ARP,sendp; sendp(Ether(dst='ff:ff:ff:ff:ff:ff')/ARP(pdst='10.0.0.200'), count=2, iface='eth0', verbose=0)" 2>/dev/null
sleep 0.4
seen=0
for i in 2 3 4 5 6; do kill "${BP[$i]}" 2>/dev/null; wait "${BP[$i]}" 2>/dev/null; tcpdump -n -r "$RUNDIR/f$i.pcap" 2>/dev/null | grep -q "who-has 10.0.0.200" && seen=$((seen+1)); done
[ "$seen" -eq 5 ] && pass "the broadcast reached all 5 other members" || fail "broadcast flood incomplete ($seen/5)"

section "a host on a non-member port cannot L2-reach the domain"
expect_noping "the outsider (routed port) cannot reach a bridged host" $T-out 10.0.0.1
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
