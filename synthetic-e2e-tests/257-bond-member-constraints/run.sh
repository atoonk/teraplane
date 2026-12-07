#!/usr/bin/env bash
# 257 — bond member configuration constraints, enforced on the wire at commit. A bond owns all L3 and
# identity config; a member is pure transport (a kernel-netdev port plus driver tuning). This test boots a
# valid bond, then tries to commit a series of configs that give a MEMBER something the bond should own -
# its own address, mac, mtu, a VLAN subinterface, a bridge membership, a second bond claiming it, or an
# inactive flag - and confirms each commit is REJECTED with a clear reason and the running bond keeps
# forwarding. This is the "what can I put on a member vs the bond" policy, verified end to end.
#
#   gen 10.0.0.10 ─ e257i teraplane  bond0 10.0.9.1 ┬ e257m0 ┐ (bridge) ─ host 10.0.9.10
#                                               └ e257m1 ┘
source "$(dirname "$0")/../lib/common.sh"
T=e257
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
BR=${T}br

section "Topology (a valid bond0 over two members into a Linux bridge)"
nsadd $T-g; nsadd $T-h
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
ip link add $BR type bridge 2>/dev/null; _LINK+=("$BR"); ip link set $BR up
ip link set $BR type bridge stp_state 0 forward_delay 0
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
vlink ${T}h $T-h eth0
ip link set ${T}h master $BR up
innns $T-h ip addr add 10.0.9.10/24 dev eth0; innns $T-h ip route add default via 10.0.9.1

# conf <m0-block> <m0-prefix> <extra-iface>: a full config with the two members and a valid bond0, where
# <m0-block> is eth0's inner statements, <m0-prefix> goes before its block (for inactive:), and
# <extra-iface> appends another top-level interface. Empty args => the valid baseline.
conf() { cat <<EOF
system { hostname $T; }
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${3:-}
    ${2:-}${T}m0 { ${1:-driver afpacket;} }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; }
}
routing { table main { } }
EOF
}
conf >"$RUNDIR/good.conf"
start_teraplane "$RUNDIR/good.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-g ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-h ping -c1 -W1 10.0.9.1 >/dev/null 2>&1

# reject <desc> <want-substring>: expects $RUNDIR/bad.conf written; the load+commit must be rejected and
# must mention <want-substring>; then reset the candidate back to the good config.
reject() {
	local desc="$1" want="$2" out
	out=$( { rc "$SOCK" config load "$RUNDIR/bad.conf"; rc "$SOCK" commit; } 2>&1 )
	if echo "$out" | grep -qiE "$want"; then pass "$desc rejected ($want)"; else fail "$desc NOT rejected (got: $(echo "$out" | tr '\n' ' ' | cut -c1-160))"; fi
	rc "$SOCK" config load "$RUNDIR/good.conf" >/dev/null 2>&1
}

section "a member may not carry L3 / identity config the bond owns"
conf "driver afpacket; address 172.16.0.1/24;"        >"$RUNDIR/bad.conf"; reject "member with its own address" "must not carry"
conf "driver afpacket; mac 02:00:00:00:00:99;"        >"$RUNDIR/bad.conf"; reject "member with its own mac"     "must not carry"
conf "driver afpacket; mtu 1400;"                     >"$RUNDIR/bad.conf"; reject "member with its own mtu"     "must not carry"
conf "driver afpacket; vlan 100 { address 10.5.0.1/24; }" >"$RUNDIR/bad.conf"; reject "member with a VLAN subif" "must not carry"
cat >"$RUNDIR/bad.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; bridge-domain lan; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; }
}
bridge-domains { lan { } }
routing { table main { } }
EOF
reject "member in a bridge domain" "must not carry"

section "a member may not be claimed twice, deactivated, or a shared-memory port"
conf "driver afpacket;" "" "bond1 { bond { member ${T}m0; } address 10.9.9.1/24; }" >"$RUNDIR/bad.conf"; reject "member claimed by two bonds" "already belongs to bond"
conf "driver afpacket;" "inactive: "                  >"$RUNDIR/bad.conf"; reject "member deactivated" "deactivated|does not exist"
conf "driver memif; memif { id 0; socket /run/${T}x.sock; } mac 02:00:00:00:00:01;" >"$RUNDIR/bad.conf"; reject "member on a shared-memory driver" "kernel-netdev|one driver"

section "a bond's VLAN subinterfaces are validated like a port's"
# bondvlan <vlan-block> [bond-statements]: the baseline with a VLAN on bond0.
bondvlan() { conf | sed "s|address 10.0.9.1/24; }|address 10.0.9.1/24; ${2:-} vlan 5 { $1 } }|"; }
bondvlan "table nope; address 10.5.0.1/24;"    >"$RUNDIR/bad.conf"; reject "bond VLAN in a table that does not exist" 'bond0 vlan 5: table "nope" does not exist'
bondvlan "mtu 9000; address 10.5.0.1/24;"      >"$RUNDIR/bad.conf"; reject "bond VLAN mtu above the bond's default" "bond0 vlan 5: mtu 9000 exceeds the parent's mtu 1500"
bondvlan "mtu 1000; address 2001:db8::1/64;"   >"$RUNDIR/bad.conf"; reject "bond VLAN with IPv6 under the IPv6 minimum" "bond0 vlan 5: effective mtu 1000 below the IPv6 minimum"
bondvlan "address 10.0.9.1/24;"                >"$RUNDIR/bad.conf"; reject "bond VLAN repeating the bond's address" "bond0 vlan 5: duplicate address 10.0.9.1/24"
# positive control: the same helper with a valid VLAN commits.
bondvlan "mtu 1400; address 10.5.0.1/24;"      >"$RUNDIR/okvlan.conf"
out=$( { rc "$SOCK" config load "$RUNDIR/okvlan.conf"; rc "$SOCK" commit; } 2>&1 )
if rc "$SOCK" show interfaces 2>/dev/null | grep -q "bond0\.5"; then pass "a valid bond VLAN commits (bond0.5 is up)"; else fail "a valid bond VLAN did not commit: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"; fi
rc "$SOCK" config load "$RUNDIR/good.conf" >/dev/null 2>&1; rc "$SOCK" commit >/dev/null 2>&1

section "every rejection left the running bond intact"
expect_ping "the original bond still forwards after all the rejected commits" $T-g 10.0.9.10
[ "$(rc "$SOCK" show bond 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -c "${T}m")" -eq 2 ] && pass "show bond still has exactly the two original members" || fail "the member set changed"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
