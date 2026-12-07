#!/usr/bin/env bash
# 456 - a linux-cp twin follows LIVE mtu and address commits.
#
# The twin got its MTU and addresses once, when the TAP was built. An MTU or an
# address change does not restart the ports, so it reached the dataplane and
# nothing else:
#
#   * `mtu 1400` committed: the dataplane enforced 1400, the twin still said
#     1500. OSPF carries the interface MTU in its DBD, so a neighbour configured
#     to match the new MTU sat in ExStart against a router that looked right in
#     `show interfaces`. Found walking mpls-frr-ldp on the release candidate.
#   * an address added by commit never appeared on the twin (a daemon bound to
#     it could not start), and a removed one stayed there (a daemon kept
#     sourcing from an address the router no longer had).
#
# The guard on the other side: an address Teraplane did not configure (one an
# operator put on the twin by hand, the kernel's fe80::) must survive commits.
#
#   peer 10.0.1.10 ── e456w  teraplane        (trunk e456w, VLAN 300 on it)
#                             │
#                          lcp-e456w, lcp-e456w.300
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-150}"
source "$(dirname "$0")/../lib/common.sh"
T=e456
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/$T-state"
TAP="lcp-${T}w"
VD="$TAP.300"
mkdir -p "$STATE"

section "Topology"
nsadd $T-w
vlink ${T}w $T-w eth0
innns $T-w ip addr add 10.0.1.10/24 dev eth0

# mkconf <mtu-stanza> <extra-address-stanza> <vlan-mtu-stanza>
mkconf() {
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}w {
        driver afpacket;
        address 10.0.1.1/24;
        address 2001:db8:456::1/64;
        $1
        $2
        linux-cp on;
        vlan 300 { address 10.0.30.1/24; $3 linux-cp on; }
    }
}
routing { table main { } }
EOF
}

commit_conf() {
	local body
	body=$(python3 -c 'import json,sys; print(json.dumps({"text": open(sys.argv[1]).read()}))' "$RUNDIR/teraplane.conf")
	api "$SOCK" -X PUT -H 'Content-Type: application/json' -d "$body" http://localhost/v1/config/candidate >/dev/null
	api "$SOCK" -X POST http://localhost/v1/config/commit
}
mtu_of() { cat "/sys/class/net/$1/mtu" 2>/dev/null; }
has_addr() { ip -o addr show dev "$1" | grep -qw "$2"; }

mkconf "" "" ""
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane did not start"; finish; exit 1; }
expect_eventually "the trunk twin $TAP exists" 15 ip link show $TAP
expect_eventually "the VLAN device $VD exists" 15 ip link show $VD
[ "$(mtu_of $TAP)" = 1500 ] && pass "boot: twin mtu 1500" || fail "boot: twin mtu $(mtu_of $TAP)"
# An address Teraplane never configured, added by hand. It must outlive commits.
ip addr add 192.0.2.99/32 dev $TAP

section "1. A live mtu commit reaches the twin and the VLAN device"
mkconf "mtu 1400;" "" ""
R=$(commit_conf)
echo "$R" | grep -q '"portRestart":true' && info "note: the mtu commit restarted ports: $R"
expect_eventually "twin $TAP mtu follows to 1400" 10 bash -c "[ \"\$(cat /sys/class/net/$TAP/mtu)\" = 1400 ]"
expect_eventually "VLAN device $VD inherits 1400" 10 bash -c "[ \"\$(cat /sys/class/net/$VD/mtu)\" = 1400 ]"
rc "$SOCK" show interfaces | grep -E "^${T}w " | grep -qw 1400 \
	&& pass "the dataplane says 1400 too" || fail "dataplane mtu: $(rc "$SOCK" show interfaces | grep -E "^${T}w ")"

section "2. A VLAN's own mtu, below the trunk's"
mkconf "mtu 1400;" "" "mtu 1300;"
commit_conf >/dev/null
expect_eventually "VLAN device $VD mtu 1300" 10 bash -c "[ \"\$(cat /sys/class/net/$VD/mtu)\" = 1300 ]"
[ "$(mtu_of $TAP)" = 1400 ] && pass "trunk twin stays 1400" || fail "trunk twin mtu $(mtu_of $TAP)"

section "3. Raising the trunk back (parent before child, or Linux refuses the child)"
mkconf "" "" ""
commit_conf >/dev/null
expect_eventually "twin $TAP back to 1500" 10 bash -c "[ \"\$(cat /sys/class/net/$TAP/mtu)\" = 1500 ]"
expect_eventually "VLAN device $VD back to 1500" 10 bash -c "[ \"\$(cat /sys/class/net/$VD/mtu)\" = 1500 ]"

section "4. An address added by commit appears on the twin; removed, it leaves"
mkconf "" "address 10.0.7.1/24; address 2001:db8:7::1/64;" ""
commit_conf >/dev/null
expect_eventually "10.0.7.1/24 appears on $TAP" 10 has_addr $TAP 10.0.7.1/24
expect_eventually "2001:db8:7::1/64 appears on $TAP" 10 has_addr $TAP 2001:db8:7::1/64
mkconf "" "" ""
commit_conf >/dev/null
expect_eventually "10.0.7.1/24 is gone from $TAP" 10 bash -c "! ip -o addr show dev $TAP | grep -qw 10.0.7.1/24"
expect_eventually "2001:db8:7::1/64 is gone from $TAP" 10 bash -c "! ip -o addr show dev $TAP | grep -qw 2001:db8:7::1/64"
has_addr $TAP 10.0.1.1/24 && pass "the configured 10.0.1.1/24 stays" || fail "the configured address was removed"

section "5. What Teraplane did not configure is not Teraplane's to remove"
has_addr $TAP 192.0.2.99/32 && pass "the hand-added 192.0.2.99/32 survived four commits" \
	|| fail "a commit deleted an address Teraplane never owned"
ip -o -6 addr show dev $TAP scope link | grep -q fe80:: && pass "the kernel's fe80:: link-local survived" \
	|| fail "the twin lost its link-local"

section "6. The twin still works after all of it"
expect_eventually "a ping sourced on the twin reaches the peer" 10 \
	ping -c1 -W2 -I $TAP 10.0.1.10

finish
