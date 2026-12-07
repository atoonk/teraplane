#!/usr/bin/env bash
# 140 — router-on-a-stick: THREE VLANs terminated as subinterfaces on ONE physical port, routing a
# full mesh between them over that single wire. Each VLAN is its own subnet; every pair reaches
# every other pair through the router, the return frames carry the correct tag, and an ACL bound to
# one VLAN subif isolates it without touching the others. Scenario 45 did two VLANs + an access
# port; this is the classic 3-arm inter-VLAN router on a trunk, plus per-subif policy.
#
#   hostA eth0.10 10.10.0.10 / hostB eth0.20 10.20.0.10 / hostC eth0.30 10.30.0.10  ─ trunk ─ e140t teraplane
source "$(dirname "$0")/../lib/common.sh"
T=e140
SOCK="$RUNDIR/$T.sock"

section "Topology (three VLAN hosts on one trunk)"
nsadd $T-a; nsadd $T-b; nsadd $T-c
ip link add ${T}br type bridge 2>/dev/null; _LINK+=(${T}br); ip link set ${T}br up
ip link set ${T}br type bridge stp_state 0 forward_delay 0
ip link add ${T}t type veth peer name ${T}tp; _LINK+=(${T}t)
ip link set ${T}tp master ${T}br up; ip link set ${T}t up
ethtool -K ${T}t tx off rx off >/dev/null 2>&1; ethtool -K ${T}tp tx off rx off >/dev/null 2>&1
i=1; for spec in "a:10:10.10.0.10:10.10.0.1" "b:20:10.20.0.10:10.20.0.1" "c:30:10.30.0.10:10.30.0.1"; do
	ns=${spec%%:*}; vid=$(echo "$spec"|cut -d: -f2); ip=$(echo "$spec"|cut -d: -f3); gw=$(echo "$spec"|cut -d: -f4)
	vlink ${T}p$i $T-$ns eth0; ip link set ${T}p$i master ${T}br up
	innns $T-$ns ip link add link eth0 name eth0.$vid type vlan id $vid; innns $T-$ns ip link set eth0.$vid up
	innns $T-$ns ip addr add "$ip/24" dev eth0.$vid; innns $T-$ns ip route add default via "$gw"
	i=$((i+1))
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}t {
        driver afpacket;
        vlan 10 {
            address 10.10.0.1/24;
        }
        vlan 20 {
            address 10.20.0.1/24;
        }
        vlan 30 {
            address 10.30.0.1/24;
            ingress-acl vlan30-in;
        }
    }
}
acl {
    filter vlan30-in {
        term no-to-b {
            destination 10.20.0.0/24;
            count blk-b;
            action deny;
        }
        default-action permit;
    }
}
routing {
    table main {
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for h in "a:10.10.0.1" "b:10.20.0.1" "c:10.30.0.1"; do innns $T-${h%%:*} ping -c1 -W1 ${h#*:} >/dev/null 2>&1; done

section "inter-VLAN routing across the one trunk (pairs the policy permits)"
expect_ping "VLAN10 hostA -> VLAN20 hostB" $T-a 10.20.0.10
expect_ping "VLAN20 hostB -> VLAN10 hostA" $T-b 10.10.0.10
expect_ping "VLAN10 hostA -> VLAN30 hostC" $T-a 10.30.0.10
expect_ping "VLAN30 hostC -> VLAN10 hostA" $T-c 10.10.0.10

section "return frames carry the correct VLAN tag"
CAP="$RUNDIR/t.pcap"; capture $T-a eth0 "vlan" "$CAP"
innns $T-a ping -c2 -i0.3 -W2 10.20.0.10 >/dev/null 2>&1
sleep 0.4; stop_capture
pcap_has_l2 "hostA sees VLAN-10 tagged frames on its arm" "$CAP" "vlan 10"

section "a per-subif ingress ACL isolates VLAN30 -> VLAN20 without touching other pairs"
expect_noping "VLAN30 hostC -> VLAN20 hostB is blocked by the subif ACL" $T-c 10.20.0.10
[ "$(acl_hits "$SOCK" no-to-b)" -gt 0 ] && pass "the vlan30-in deny term counted the blocked traffic" || fail "vlan30 ACL term recorded no hits"
expect_ping "but VLAN30 hostC -> VLAN10 hostA still works (policy is per-pair)" $T-c 10.10.0.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
