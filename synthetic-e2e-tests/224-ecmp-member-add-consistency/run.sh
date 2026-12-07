#!/usr/bin/env bash
# 224 — ECMP consistency when a member is ADDED live. teraplane uses fixed hash buckets, so adding a third
# next-hop to a two-way ECMP route should move only about 1/3 of flows (the buckets reassigned to the new
# path) and leave the rest on their existing path - a naive modulo-rehash would move the majority. This
# maps flows to paths, adds a member via commit, and confirms the new path is used while most flows stay
# put. Complements scenario 48 (consistency on member REMOVAL).
#
#   hostA 10.0.0.10 ─ e224a teraplane ┬ e224b nextB 10.9.0.2 ┐
#                                 ├ e224c nextC 10.8.0.2 ├ 10.20.0.0/24 ECMP
#                                 └ e224d nextD 10.7.0.2 ┘ (added live)
source "$(dirname "$0")/../lib/common.sh"
T=e224
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Topology (two-way ECMP to start)"
nsadd $T-a; nsadd $T-b; nsadd $T-c; nsadd $T-d
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0; vlink ${T}d $T-d eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-c ip addr add 10.8.0.2/24 dev eth0; innns $T-d ip addr add 10.7.0.2/24 dev eth0
MB=$(innns $T-b cat /sys/class/net/eth0/address); MC=$(innns $T-c cat /sys/class/net/eth0/address); MD=$(innns $T-d cat /sys/class/net/eth0/address)
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
    ${T}d { driver afpacket; address 10.7.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.2; next-hop 10.8.0.2; }
    }
    neighbor 10.9.0.2 $MB;
    neighbor 10.8.0.2 $MC;
    neighbor 10.7.0.2 $MD;
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
IMAC=$(cat /sys/class/net/${T}a/address)

# map each flow (dst 10.20.0.i) to the egress port it took
declare -A MAP
buildmap() {
	MAP=()
	local qb qc qd
	ip netns exec $T-b tcpdump -n --immediate-mode -i eth0 -w "$RUNDIR/b.pcap" "ip and dst net 10.20.0.0/24" >/dev/null 2>&1 & qb=$!
	ip netns exec $T-c tcpdump -n --immediate-mode -i eth0 -w "$RUNDIR/c.pcap" "ip and dst net 10.20.0.0/24" >/dev/null 2>&1 & qc=$!
	ip netns exec $T-d tcpdump -n --immediate-mode -i eth0 -w "$RUNDIR/d.pcap" "ip and dst net 10.20.0.0/24" >/dev/null 2>&1 & qd=$!
	sleep 0.4
	innns $T-a python3 -c "from scapy.all import *
sendp([Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='10.20.0.%d'%i)/UDP(sport=1000+i,dport=80)/Raw(b'x') for i in range(1,91)], iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
	sleep 0.6; kill $qb $qc $qd 2>/dev/null; wait $qb $qc $qd 2>/dev/null
	local p
	for p in b c d; do
		for i in $(tcpdump -nr "$RUNDIR/$p.pcap" 2>/dev/null | grep -oE "10\.20\.0\.[0-9]+" | grep -oE "[0-9]+$" | sort -u); do MAP[$i]=$p; done
	done
}

section "map flows across the two initial paths"
buildmap
before=$(for k in "${!MAP[@]}"; do echo "$k=${MAP[$k]}"; done)
b1=$(echo "$before" | grep -c "=b"); c1=$(echo "$before" | grep -c "=c"); mapped1=$(echo "$before" | grep -c "=")
info "initial: B=$b1 C=$c1 (mapped $mapped1)"
[ "$b1" -ge 1 ] && [ "$c1" -ge 1 ] && pass "both initial paths carry flows" || fail "an initial path was unused (B=$b1 C=$c1)"

section "add a third member (10.7.0.2) live via a config commit"
cat >"$RUNDIR/teraplane3.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
    ${T}d { driver afpacket; address 10.7.0.1/24; }
}
routing {
    table main {
        route 10.20.0.0/24 { next-hop 10.9.0.2; next-hop 10.8.0.2; next-hop 10.7.0.2; }
    }
    neighbor 10.9.0.2 $MB;
    neighbor 10.8.0.2 $MC;
    neighbor 10.7.0.2 $MD;
}
EOF
rc "$SOCK" config load "$RUNDIR/teraplane3.conf" >/dev/null 2>&1
expect_ok "commit the added ECMP member" rc "$SOCK" commit
expect_show "the route now has three next-hops" "$SOCK" "10.7.0.2" -- show routes
sleep 0.5

section "only ~1/3 of flows move; the new path is used; the rest stay"
declare -A OLD; for k in "${!MAP[@]}"; do OLD[$k]=${MAP[$k]}; done
buildmap
moved=0; stayed=0; tod=0
for k in "${!OLD[@]}"; do
	n=${MAP[$k]}
	[ -z "$n" ] && continue
	if [ "$n" != "${OLD[$k]}" ]; then moved=$((moved+1)); else stayed=$((stayed+1)); fi
	[ "$n" = d ] && tod=$((tod+1))
done
tot=$((moved+stayed))
info "after add: moved=$moved stayed=$stayed to-new-path=$tod of $tot"
[ "$tod" -ge 1 ] && pass "the newly added path carries traffic ($tod flows)" || fail "the new member got no traffic"
[ "$tot" -gt 0 ] && [ $((moved*100/tot)) -le 55 ] && pass "the majority of flows kept their path (only $((moved*100/tot))% moved: consistent hashing)" || fail "too many flows moved ($moved/$tot: looks like a full rehash)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
