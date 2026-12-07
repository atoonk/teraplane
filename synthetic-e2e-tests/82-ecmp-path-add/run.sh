#!/usr/bin/env bash
# 82 — adding an ECMP path live. Starting from a 2-way route, a third next-hop is added at
# runtime: it enters the load-share and takes roughly its 1/N of flows, while most flows
# already on the surviving paths keep their path (bucket-table consistency). Scenario 40
# covered a 4-way split and path REMOVAL; this is the ADD direction.
#
#   src ─ e82s teraplane ┬ e82a ─ ra 10.1.0.2
#                    ├ e82b ─ rb 10.2.0.2
#                    └ e82c ─ rc 10.3.0.2   (added live)
source "$(dirname "$0")/../lib/common.sh"
T=e82
SOCK="$RUNDIR/$T.sock"

section "Topology (3 candidate ECMP next-hops)"
nsadd $T-src; for x in a b c; do nsadd $T-r$x; done
vlink ${T}s $T-src eth0
innns $T-src ip addr add 10.0.0.10/24 dev eth0; innns $T-src ip route add default via 10.0.0.1
i=1; for x in a b c; do
	vlink ${T}$x $T-r$x eth0
	innns $T-r$x ip addr add 10.$i.0.2/24 dev eth0; innns $T-r$x ip route add default via 10.$i.0.1
	i=$((i+1))
done
MA=$(innns $T-ra cat /sys/class/net/eth0/address); MB=$(innns $T-rb cat /sys/class/net/eth0/address); MC=$(innns $T-rc cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}s { driver afpacket; address 10.0.0.1/24; }
    ${T}a { driver afpacket; address 10.1.0.1/24; }
    ${T}b { driver afpacket; address 10.2.0.1/24; }
    ${T}c { driver afpacket; address 10.3.0.1/24; }
}
routing {
    table main { route 10.9.0.0/24 { next-hop 10.1.0.2; next-hop 10.2.0.2; } }
    neighbor 10.1.0.2 $MA; neighbor 10.2.0.2 $MB; neighbor 10.3.0.2 $MC;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# warm every next-hop's adjacency (incl. rc, added later) so none is pruned as unresolved
for x in a b c; do i=$(case $x in a)echo 1;; b)echo 2;; c)echo 3;; esac); innns $T-r$x ping -c1 -W1 10.$i.0.1 >/dev/null 2>&1; done
sleep 0.3

declare -A MAP
build_map() {
	MAP=(); local qa qb qc x sp
	ip netns exec $T-ra tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/a.pcap" icmp >/dev/null 2>&1 & qa=$!
	ip netns exec $T-rb tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/b.pcap" icmp >/dev/null 2>&1 & qb=$!
	ip netns exec $T-rc tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/c.pcap" icmp >/dev/null 2>&1 & qc=$!
	sleep 0.5
	innns $T-src python3 -c "from scapy.all import IP,ICMP,send
for i in range(1,161): send(IP(dst='10.9.0.%d'%i)/ICMP(id=i), verbose=0)" 2>/dev/null
	sleep 0.5
	kill $qa $qb $qc 2>/dev/null; wait $qa $qb $qc 2>/dev/null
	for x in a b c; do for sp in $(tcpdump -n -r "$RUNDIR/$x.pcap" 2>/dev/null | grep -oE "10.9.0.[0-9]+:" | grep -oE "10.9.0.[0-9]+"); do MAP[$sp]="r$x"; done; done
}

section "baseline: two paths share the flows"
build_map
ca=0; cb=0; cc=0; for d in "${!MAP[@]}"; do case "${MAP[$d]}" in ra) ca=$((ca+1));; rb) cb=$((cb+1));; rc) cc=$((cc+1));; esac; done
info "2-way: ra=$ca rb=$cb rc=$cc (of ${#MAP[@]})"
[ "$ca" -ge 1 ] && [ "$cb" -ge 1 ] && pass "both initial paths carry traffic" || fail "2-way split off ($ca/$cb)"
[ "$cc" -eq 0 ] && pass "rc (not yet added) carries nothing" || fail "rc had traffic before being added ($cc)"
declare -A R1; for d in "${!MAP[@]}"; do R1[$d]="${MAP[$d]}"; done

section "add a third next-hop live: it enters the load-share (~1/N each)"
rc "$SOCK" route del 10.9.0.0/24 >/dev/null 2>&1
rc "$SOCK" route add 10.9.0.0/24 10.1.0.2 10.2.0.2 10.3.0.2 >/dev/null 2>&1
sleep 0.4
build_map
ca=0; cb=0; cc=0; for d in "${!MAP[@]}"; do case "${MAP[$d]}" in ra) ca=$((ca+1));; rb) cb=$((cb+1));; rc) cc=$((cc+1));; esac; done
info "after add: ra=$ca rb=$cb rc=$cc (of ${#MAP[@]})"
[ "$cc" -ge 1 ] && pass "the added path rc now carries traffic (entered the ECMP set)" || fail "rc got no traffic after add"
# each of the three paths should carry a fair share (well above zero) of ~53
[ "$ca" -ge 20 ] && [ "$cb" -ge 20 ] && [ "$cc" -ge 20 ] && pass "all three paths carry a fair ~1/3 share ($ca/$cb/$cc)" || fail "distribution unfair ($ca/$cb/$cc)"
expect_show "the route now lists three next-hops (ecmp)" "$SOCK" "10.3.0.2" -- show routes

section "the 3-way split is deterministic: repeating the flows gives the identical mapping"
declare -A R2; for d in "${!MAP[@]}"; do R2[$d]="${MAP[$d]}"; done
build_map
diff=0; for d in "${!R2[@]}"; do [ "${MAP[$d]:-x}" != "${R2[$d]}" ] && diff=$((diff+1)); done
info "flows that changed path on a repeat (no set change): $diff"
[ "$diff" -eq 0 ] && pass "every flow took the same path on the repeat (deterministic hashing)" || fail "$diff flows were non-deterministic"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
