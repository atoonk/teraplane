#!/usr/bin/env bash
# 252 — live bond member add/remove (Phase 2). A third member link is added to a running bond via commit
# and later removed, while traffic flows. Adding a member must move only ~1/K of flows onto it (consistent
# hashing, not a full reshuffle) and never break reachability; removing it must redistribute just its
# flows. The third member is present as a bare interface from boot (its device is open); the bond only
# re-points it in/out live - no restart.
#
#   gen 10.0.0.10 ─ e252i teraplane ┬ e252m0 ┐
#                    bond0 10.0.9.1 ├ e252m1 ├ (bridge) ─ host 10.0.9.10
#                                   └ e252m2 ┘ (added/removed live)
source "$(dirname "$0")/../lib/common.sh"
T=e252
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
BR=${T}br

section "Topology (bond over m0,m1; m2 is a bare member candidate wired to the bridge)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1 ${T}m2; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0
ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1
mkconf() { cat <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    ${T}m2 { driver afpacket; }
    bond0  { bond { $1 } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
EOF
}
mkconf "member ${T}m0; member ${T}m1;" >"$RUNDIR/teraplane.conf"
mkconf "member ${T}m0; member ${T}m1; member ${T}m2;" >"$RUNDIR/teraplane3.conf"
# a separate 2-member file for the removal: the daemon rewrites its boot -config
# file (teraplane.conf) on commit, so reloading it would re-apply the added member.
mkconf "member ${T}m0; member ${T}m1;" >"$RUNDIR/teraplane2.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1
innns $T-g ping -c1 -W1 10.0.9.10 >/dev/null 2>&1   # resolve the host neighbor on the bond
IMAC=$(cat /sys/class/net/${T}i/address) # the router port the host sends to

# map 240 flows to the member each egresses on (by capturing on all three member far ends)
declare -A MAP
buildmap() {
	MAP=()
	local q0 q1 q2
	tcpdump -ln -i ${T}m0b --immediate-mode -w "$RUNDIR/b0.pcap" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q0=$!
	tcpdump -ln -i ${T}m1b --immediate-mode -w "$RUNDIR/b1.pcap" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q1=$!
	tcpdump -ln -i ${T}m2b --immediate-mode -w "$RUNDIR/b2.pcap" "udp and dst 10.0.9.10" >/dev/null 2>&1 & q2=$!
	sleep 0.4
	innns $T-g python3 -c "from scapy.all import *
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.0.9.10')/UDP(sport=20000+i,dport=9)/Raw(bytes([i&0xff,(i>>8)&0xff])) for i in range(240)], iface='eth0', inter=0.003, verbose=0)" 2>/dev/null
	sleep 0.6; kill $q0 $q1 $q2 2>/dev/null; wait $q0 $q1 $q2 2>/dev/null
	local m
	for m in 0 1 2; do
		for sp in $(tcpdump -nr "$RUNDIR/b$m.pcap" 2>/dev/null | grep -oE "10.0.0.10.[0-9]+ >" | grep -oE "\.[0-9]+ >" | grep -oE "[0-9]+"); do
			MAP[$sp]=$m
		done
	done
}

section "baseline: flows spread over the two members; m2 is idle"
buildmap
before=$(for k in "${!MAP[@]}"; do echo "$k=${MAP[$k]}"; done)
b0=$(echo "$before" | grep -c "=0"); b1=$(echo "$before" | grep -c "=1"); b2=$(echo "$before" | grep -c "=2"); bmapped=$(echo "$before" | grep -c "=")
info "before: m0=$b0 m1=$b1 m2=$b2 (mapped $bmapped)"
[ "$b0" -ge 1 ] && [ "$b1" -ge 1 ] && pass "both initial members carry flows" || fail "an initial member is idle (m0=$b0 m1=$b1)"
[ "$b2" -eq 0 ] && pass "the not-yet-added member m2 is idle" || fail "m2 carried traffic before being added ($b2)"

section "add m2 to the bond live via commit"
rc "$SOCK" config load "$RUNDIR/teraplane3.conf" >/dev/null 2>&1
expect_ok "commit the added member" rc "$SOCK" commit
expect_show "show bond now lists m2" "$SOCK" "${T}m2" -- show bond
sleep 0.5
expect_ping "reachability is uninterrupted after the add" $T-g 10.0.9.10

section "only ~1/3 of flows moved; m2 now carries traffic; survivors mostly stayed"
declare -A OLD; for k in "${!MAP[@]}"; do OLD[$k]=${MAP[$k]}; done
buildmap
moved=0; stayed=0; tom2=0; tot=0
for k in "${!OLD[@]}"; do
	n=${MAP[$k]}; [ -z "$n" ] && continue
	tot=$((tot+1))
	if [ "$n" != "${OLD[$k]}" ]; then moved=$((moved+1)); else stayed=$((stayed+1)); fi
	[ "$n" = 2 ] && tom2=$((tom2+1))
done
info "after add: moved=$moved stayed=$stayed to-m2=$tom2 of $tot"
[ "$tom2" -ge 1 ] && pass "the newly added member m2 carries traffic ($tom2 flows)" || fail "m2 got no traffic after the add"
[ "$tot" -gt 0 ] && [ $((moved*100/tot)) -le 55 ] && pass "most flows kept their member (only $((moved*100/tot))% moved: consistent hashing)" || fail "too many flows moved ($moved/$tot)"

section "remove m2 live: its flows redistribute, reachability holds"
rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null 2>&1
expect_ok "commit the removal" rc "$SOCK" commit
expect_noshow "show bond no longer lists m2" "$SOCK" "${T}m2" -- show bond
sleep 0.5
buildmap
a2=$(for k in "${!MAP[@]}"; do echo "${MAP[$k]}"; done | grep -c "^2$")
[ "$a2" -eq 0 ] && pass "no flow egresses the removed member m2" || fail "$a2 flows still on the removed m2"
expect_ping "reachability holds after the removal" $T-g 10.0.9.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
