#!/usr/bin/env bash
# 05 — IRB / BVI + L2 bridging. Two VLAN-10 hosts share a bridge domain whose
# gateway is a BVI (irb.10); a third host is routed. Validates L2 bridging both
# families, MAC learning, the BVI as gateway, and routing in AND out of the
# bridge (the rwArc path fixed earlier this session), then the show output.
#
#   c1 10.5.0.10 / 2001:db8:5::10 (vlan10) ─ e05a ┐
#                                                  ├ bd5 ── BVI irb.10 10.5.0.1 / 2001:db8:5::1
#   c2 10.5.0.11 / 2001:db8:5::11 (vlan10) ─ e05b ┘        e05r 10.20.0.1 ── r 10.20.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e05
SOCK="$RUNDIR/$T.sock"

# a VLAN-10 bridged host: eth0 + eth0.10 subif carrying L3
vhost() { # <ns> <v4/plen> <v6/plen> <gw4> <gw6>
	local ns="$1"
	innns "$ns" ip link add link eth0 name eth0.10 type vlan id 10
	innns "$ns" ip link set eth0.10 up
	innns "$ns" ip addr add "$2" dev eth0.10
	innns "$ns" ip -6 addr add "$3" dev eth0.10 nodad
	innns "$ns" ip route add default via "$4"
	innns "$ns" ip -6 route add default via "$5"
}

section "Topology (2 bridged VLAN hosts + 1 routed host)"
nsadd $T-c1; nsadd $T-c2; nsadd $T-r
vlink ${T}a $T-c1 eth0
vlink ${T}b $T-c2 eth0
vlink ${T}r $T-r  eth0
vhost $T-c1 10.5.0.10/24 2001:db8:5::10/64 10.5.0.1 2001:db8:5::1
vhost $T-c2 10.5.0.11/24 2001:db8:5::11/64 10.5.0.1 2001:db8:5::1
innns $T-r ip addr add 10.20.0.10/24 dev eth0
innns $T-r ip -6 addr add 2001:db8:20::10/64 dev eth0 nodad
innns $T-r ip route add default via 10.20.0.1
innns $T-r ip -6 route add default via 2001:db8:20::1
C1MAC=$(innns $T-c1 cat /sys/class/net/eth0.10/address)
C2MAC=$(innns $T-c2 cat /sys/class/net/eth0.10/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; vlan 10 { bridge-domain bd5; } }
    ${T}b { driver afpacket; vlan 10 { bridge-domain bd5; } }
    ${T}r { driver afpacket; address 10.20.0.1/24; address 2001:db8:20::1/64; }
    irb   { unit 10 { address 10.5.0.1/24; address 2001:db8:5::1/64; } }
}
bridge-domains { bd5 { l3-interface irb.10; mac 02:00:00:00:05:01; } }
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "L2 bridging within the domain (host <-> host, both families)"
expect_ping  "c1 -> c2 bridged (v4)"  $T-c1 10.5.0.11
expect_ping6 "c1 -> c2 bridged (v6)"  $T-c1 2001:db8:5::11
expect_ping  "c2 -> c1 bridged (v4)"  $T-c2 10.5.0.10

section "BVI is the gateway (routed traffic terminates on the SVI)"
expect_ping  "c1 -> BVI 10.5.0.1 (v4)"       $T-c1 10.5.0.1
expect_ping6 "c1 -> BVI 2001:db8:5::1 (v6)"  $T-c1 2001:db8:5::1

section "Routed OUT of the bridge (BVI -> routed peer)"
expect_ping  "c1 -> r 10.20.0.10 (v4)"       $T-c1 10.20.0.10
expect_ping6 "c1 -> r 2001:db8:20::10 (v6)"  $T-c1 2001:db8:20::10

section "Routed INTO the bridge (routed peer -> bridged host; the rwArc fix)"
# the egress frame must be VLAN-10 tagged, else the bridged host never sees it
CAP="$RUNDIR/c1.pcap"
capture $T-c1 eth0 "" "$CAP"
_ping $T-r "" 10.5.0.10 >/dev/null 2>&1
stop_capture
expect_ping  "r -> c1 10.5.0.10 (v4, routed then bridged)"      $T-r 10.5.0.10
expect_ping6 "r -> c1 2001:db8:5::10 (v6, routed then bridged)" $T-r 2001:db8:5::10
pcap_has_l2 "egress into the bridge is VLAN-10 tagged" "$CAP" "vlan 10"

section "MAC learning + show bridge-domains"
expect_show "bridge-domain bd5 lists member ${T}a"  "$SOCK" "${T}a" -- show bridge-domains
expect_show "bridge-domain bd5 lists member ${T}b"  "$SOCK" "${T}b" -- show bridge-domains
expect_show "bd5 binds the BVI irb.10"              "$SOCK" "irb.10|irb\\.10|BVI" -- show bridge-domains
expect_show "MAC table learned c1 ($C1MAC)"         "$SOCK" "$(echo $C1MAC | tr a-z A-Z)|$C1MAC" -- show bridge-domains
expect_show "MAC table learned c2 ($C2MAC)"         "$SOCK" "$(echo $C2MAC | tr a-z A-Z)|$C2MAC" -- show bridge-domains

section "the BVI has a link-local of its own (a routed interface, not a bridge member)"
# 02:00:00:00:05:01 -> fe80::ff:fe00:501. The BVI is marked in the same
# per-interface table as its members (l2-flood finds its domain that way), so
# an eligibility check that reads "in a bridge domain" as "bridge member"
# takes the gateway's link-local away -- and no ping to a global notices.
BVILL="fe80::ff:fe00:501"
LISTED=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print(",".join([i for i in json.load(sys.stdin) if i["name"]=="irb.10"][0].get("addresses",[])))')
case ",$LISTED," in *",$BVILL/64,"*) pass "show interfaces lists the BVI's link-local $BVILL/64";; *) fail "irb.10 lists [$LISTED], expected $BVILL/64";; esac
# The BVI MAC belongs to no veth, so only the router can answer this one.
got=$(innns $T-c1 ping6 -c4 -i 0.3 -W1 "$BVILL%eth0.10" 2>&1 | grep -c "bytes from $BVILL")
[ "$got" -ge 2 ] && pass "c1 pings the BVI's link-local $BVILL ($got replies)" || fail "no echo replies from the BVI's link-local $BVILL ($got)"

section "show neighbors resolves bridged hosts on the BVI"
expect_show "neighbor c1 on the BVI (ARP)"    "$SOCK" "10.5.0.10" -- show neighbors
expect_show "neighbor c1 on the BVI (ND, v6)" "$SOCK" "2001:db8:5::10" -- show neighbors

section "moving l3-interface to another irb unit takes the old gateway with it"
# A domain has ONE BVI, so pointing l3-interface at irb.20 re-uses that
# interface: irb.10's addresses have to leave with it. Nothing else says so --
# the units' own config is unchanged, so the commit carries a single IRB change
# and no address diff follows to clean up. c1 gets an address in the new subnet
# so the new gateway can be proven to work, not merely the old one to be gone.
innns $T-c1 ip addr add 10.5.20.10/24 dev eth0.10
rc "$SOCK" set interfaces irb unit 20 address 10.5.20.1/24 >/dev/null 2>&1
rc "$SOCK" set bridge-domains bd5 l3-interface irb.20 >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "move-bvi-unit" 2>&1)
case "$out" in *"omplete"*|*"ommitted"*) pass "the commit moved bd5's l3-interface to irb.20";; *) fail "commit rejected: $(echo "$out" | head -2 | tr '\n' ' ')";; esac
innns $T-c1 ip neigh flush all 2>/dev/null; innns $T-c1 ip -6 neigh flush all 2>/dev/null
expect_ping   "c1 reaches the new gateway 10.5.20.1"           $T-c1 10.5.20.1
expect_noping "the old gateway 10.5.0.1 is gone with irb.10"   $T-c1 10.5.0.1
# ...and `show interfaces` has to agree with the forwarding plane. The old unit
# kept the BVI's ifID in the runner's map, so it went on reporting the BVI's
# link-local beside an address that no longer forwards anywhere -- while a cold
# boot of the identical config shows neither.
OLDLL=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys
i=[i for i in json.load(sys.stdin) if i["name"]=="irb.10"]
print(" ".join([a for a in (i[0].get("addresses") or []) if a.startswith("fe80")]) if i else "")')
[ -z "$OLDLL" ] && pass "irb.10 no longer advertises a link-local it does not own" || fail "irb.10 still lists [$OLDLL] after the move"
NEWLL=$(rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys
i=[i for i in json.load(sys.stdin) if i["name"]=="irb.20"]
print(" ".join([a for a in (i[0].get("addresses") or []) if a.startswith("fe80")]) if i else "")')
case "$NEWLL" in fe80:*) pass "irb.20 has the BVI's link-local $NEWLL";; *) fail "irb.20 lists no link-local [$NEWLL]";; esac

section "Negative: nonexistent host in the domain is unreachable"
expect_noping "c1 -> 10.5.0.99 (no such host, ARP unanswered)" $T-c1 10.5.0.99

finish
