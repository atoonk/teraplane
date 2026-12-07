#!/usr/bin/env bash
# 45 — an 802.1Q trunk: one physical port carries two VLANs, each an L3 subinterface
# with its own subnet and gateway (router-on-a-stick). Frames arrive tagged; teraplane
# terminates each VLAN on its own subif, routes between a VLAN and an access port, and
# the return frame carries the correct tag. VLAN separation is enforced: a tag-10 subif
# does not answer for the tag-20 subnet.
#
#   hostT ─ e45t (TRUNK: vlan 10 = 10.10.0.1, vlan 20 = 10.20.0.1) teraplane e45c ─ hostC 10.30.0.10 (access)
#     hostT.eth0.10 = 10.10.0.10 (VLAN 10),  hostT.eth0.20 = 10.20.0.10 (VLAN 20)
source "$(dirname "$0")/../lib/common.sh"
T=e45
SOCK="$RUNDIR/$T.sock"

section "Topology (802.1Q trunk + access port)"
nsadd $T-t; nsadd $T-c
vlink ${T}t $T-t eth0; vlink ${T}c $T-c eth0
# trunk host: two tagged subinterfaces
innns $T-t ip link add link eth0 name eth0.10 type vlan id 10
innns $T-t ip addr add 10.10.0.10/24 dev eth0.10; innns $T-t ip link set eth0.10 up
innns $T-t ip link add link eth0 name eth0.20 type vlan id 20
innns $T-t ip addr add 10.20.0.10/24 dev eth0.20; innns $T-t ip link set eth0.20 up
innns $T-t ip route add 10.30.0.0/24 via 10.10.0.1   # reach the access subnet over VLAN 10
# access host
innns $T-c ip addr add 10.30.0.10/24 dev eth0; innns $T-c ip route add default via 10.30.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}t { driver afpacket;
        vlan 10 { address 10.10.0.1/24; }
        vlan 20 { address 10.20.0.1/24; }
    }
    ${T}c { driver afpacket; address 10.30.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "each VLAN terminates on its own L3 subinterface"
expect_ping "VLAN 10 host reaches its gateway 10.10.0.1"  $T-t 10.10.0.1
expect_ping "VLAN 20 host reaches its gateway 10.20.0.1"  $T-t 10.20.0.1

section "inter-VLAN / VLAN-to-access routing (router-on-a-stick)"
expect_ping "VLAN 10 host routes to the access host 10.30.0.10" $T-t 10.30.0.10

section "frames are tagged on the trunk, untagged on the access port"
CAPt="$RUNDIR/trunk.pcap"
ip netns exec $T-t tcpdump -i eth0 -n -e --immediate-mode -w "$CAPt" >/dev/null 2>&1 & PT=$!; _PIDS+=("$PT")
CAPc="$RUNDIR/acc.pcap"
ip netns exec $T-c tcpdump -i eth0 -n -e --immediate-mode -w "$CAPc" >/dev/null 2>&1 & PC=$!; _PIDS+=("$PC")
sleep 0.6
innns $T-t ping -c2 -i0.3 -W1 -I 10.20.0.10 10.20.0.1 >/dev/null 2>&1   # VLAN 20 traffic
innns $T-t ping -c2 -i0.3 -W1 10.30.0.10 >/dev/null 2>&1                # VLAN 10 -> access
sleep 0.4
kill $PT $PC 2>/dev/null; wait $PT $PC 2>/dev/null
pcap_has_l2 "trunk carries VLAN-10 tagged frames"  "$CAPt" "vlan 10"
pcap_has_l2 "trunk carries VLAN-20 tagged frames"  "$CAPt" "vlan 20"
if tcpdump -e -n -r "$CAPc" 2>/dev/null | grep -q "vlan "; then fail "access port wrongly carried a VLAN tag"; else pass "access port frames are untagged"; fi

section "VLAN separation: the VLAN-10 gateway does not answer for the VLAN-20 subnet"
# ping the VLAN-20 gateway address using VLAN-10-tagged frames (wrong tag) -> no reply
OUT=$(innns $T-t ping -c2 -i0.3 -W1 -I eth0.10 10.20.0.1 2>&1)
echo "$OUT" | grep -qE " 0 received|100% packet loss" && pass "a VLAN-10 frame gets no answer for the VLAN-20 gateway (separation holds)" || fail "VLAN separation broken: $OUT"

section "show interfaces lists both subinterfaces"
expect_show "show interfaces has the .10 subif" "$SOCK" "${T}t.10|10.10.0.1" -- show interfaces
expect_show "show interfaces has the .20 subif" "$SOCK" "${T}t.20|10.20.0.1" -- show interfaces
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
