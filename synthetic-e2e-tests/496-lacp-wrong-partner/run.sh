#!/usr/bin/env bash
# 496 - A member cabled to a different switch stays out of the bundle.
#
#                                    +-- e496m0 ==== m0 --+ switch A: kernel bond (802.3ad)
#   gen 10.0.0.10 -- e496i Teraplane +-- e496m1 ==== m1 --+ 10.0.9.10
#                     bond0 10.0.9.1 |
#                                    +-- e496m2 ==== m2 ---- switch B: another kernel bond
#                                                            10.0.9.20
#
# Three links in one bond, two to switch A and one, by mistake, to switch B.
# Both switches speak LACP and each would agree to a bundle. A static bond
# would hash a third of the traffic to B. LACP sees two partners and one
# bundle talks to one partner: the two links to A form it, and the link to B
# is standby. It carries nothing either way, and `show bonds` says why.
#
# The lab then takes switch A away. B's link is now the only one with a
# partner, so the bundle moves to B. When A returns with two links to B's one
# the bundle moves back.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e496
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology"
nsadd $T-g; nsadd $T-a; nsadd $T-b
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
mlink ${T}m0 $T-a m0
mlink ${T}m1 $T-a m1
mlink ${T}m2 $T-b m2
kbond $T-a bond0 10.0.9.10/24 "lacp_rate fast" m0 m1
kbond $T-b bond0 10.0.9.20/24 "lacp_rate fast" m2
innns $T-a ip route add default via 10.0.9.1
innns $T-b ip route add default via 10.0.9.1
AMAC=$(innns $T-a cat /sys/class/net/bond0/address)
BMAC=$(innns $T-b cat /sys/class/net/bond0/address)
cat >"$RUNDIR/teraplane.conf" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    ${T}m2 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; member ${T}m2; lacp active; } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
info "switch A is $AMAC, switch B is $BMAC"

F() { lacp_field "$SOCK" bond0 ${T}$1 $2; }
with_a() {
	lacp_is "$SOCK" bond0 ${T}m0 state distributing && lacp_is "$SOCK" bond0 ${T}m1 state distributing &&
		lacp_is "$SOCK" bond0 ${T}m2 selected standby && kbond_bundled $T-a bond0 m0 && kbond_bundled $T-a bond0 m1
}
# standby_m2 <what> : the link to B is out of the bundle in every way that matters.
standby_m2() {
	[ "$(F m2 partner.system)" = "$BMAC" ] && pass "$1: ${T}m2 has heard switch B ($BMAC)" || fail "$1: ${T}m2 partner [$(F m2 partner.system)]"
	[ "$(F m0 partner.system)" = "$AMAC" ] && [ "$(F m1 partner.system)" = "$AMAC" ] && pass "$1: ${T}m0 and ${T}m1 are with switch A" || fail "$1: partners $(F m0 partner.system) $(F m1 partner.system)"
	[ "$(F m2 up)" = false ] && pass "$1: ${T}m2 is not in the load-balance set" || fail "$1: ${T}m2 is in the load-balance set"
	case "$(F m2 flags)" in ???---*) pass "$1: ${T}m2 flags $(F m2 flags): not in sync, not collecting, not distributing";; *) fail "$1: ${T}m2 flags [$(F m2 flags)]";; esac
	expect_show "$1: show bonds marks ${T}m2 (other partner)" "$SOCK" "${T}m2 +[a-z]+ \(other partner\)" -- show bonds
	if kbond_bundled $T-b bond0 m2; then fail "$1: switch B believes it has a bundle with Teraplane"; else pass "$1: switch B was not told it is in a bundle"; fi
}

section "two links to A form the bundle; the link to B is standby"
expect_eventually "${T}m0 and ${T}m1 distributing with A, ${T}m2 standby" 15 with_a
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'
standby_m2 "at start"

section "nothing crosses the standby link, in either direction"
# Out: everything for A's host goes over A's links, and nothing but LACPDUs leaves ${T}m2.
capture $T-b m2 "not ether proto 0x8809 and not ether src $BMAC" "$RUNDIR/m2out.pcap"; CAPB=$_CAP_PID
expect_ping "gen -> A's host" $T-g 10.0.9.10
spread $T-g 10.0.0.10 10.0.9.10 $T-a m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && pass "192 packets to A's host, over both of A's links (${SPREAD[0]} + ${SPREAD[1]})" || fail "to A: m0=${SPREAD[0]} m1=${SPREAD[1]}"
expect_noping "gen -> B's host: B is not part of this network" $T-g 10.0.9.20
kill $CAPB 2>/dev/null; wait $CAPB 2>/dev/null
n=$(tcpdump -n -e -r "$RUNDIR/m2out.pcap" 2>/dev/null | wc -l)
[ "$n" -eq 0 ] && pass "Teraplane sent nothing but LACPDUs on ${T}m2" || { fail "$n frames left on ${T}m2"; tcpdump -n -e -r "$RUNDIR/m2out.pcap" 2>/dev/null | head -5; }
# In: frames that B sends anyway are refused. B's own bond is down (it has no
# partner in sync), so they are written straight onto its member.
D0=$(lacp_drops "$SOCK")
capture $T-b m2 "arp and ether dst $BMAC" "$RUNDIR/m2arp.pcap"; CAPB=$_CAP_PID
innns $T-b python3 - "$BMAC" <<'PY'
import sys
from scapy.all import ARP, Ether, sendp
mac = sys.argv[1]
sendp(Ether(dst="ff:ff:ff:ff:ff:ff", src=mac) / ARP(op=1, hwsrc=mac, psrc="10.0.9.20", pdst="10.0.9.1"),
      iface="m2", count=10, inter=0.05, verbose=False)
PY
sleep 0.5
kill $CAPB 2>/dev/null; wait $CAPB 2>/dev/null
D1=$(lacp_drops "$SOCK")
n=$(tcpdump -n -r "$RUNDIR/m2arp.pcap" 2>/dev/null | wc -l)
[ "$n" -eq 0 ] && pass "10 ARP requests for the bond's address arriving on ${T}m2 got no reply" || fail "$n ARP replies went back to B"
[ $((D1 - D0)) -ge 10 ] && pass "they are counted: drop lacp-not-collecting rose by $((D1 - D0))" || fail "lacp-not-collecting rose by $((D1 - D0)), want at least 10"

section "switch A goes away: the bundle moves to B"
ip -n $T-a link set m0 down; ip -n $T-a link set m1 down
expect_eventually "${T}m2 distributing, with switch B" 15 lacp_is "$SOCK" bond0 ${T}m2 state distributing
expect_eventually "switch B has m2 in its bundle" 10 kbond_bundled $T-b bond0 m2
[ "$(F m0 up)$(F m1 up)" = falsefalse ] && pass "${T}m0 and ${T}m1 are out of the load-balance set" || fail "m0 up=$(F m0 up), m1 up=$(F m1 up)"
case "$(F m0 flags)$(F m1 flags)" in ???---?????---??) pass "neither is in sync, collecting or distributing ($(F m0 flags), $(F m1 flags))";; *) fail "flags $(F m0 flags) $(F m1 flags)";; esac
expect_noping "gen -> A's host is unreachable" $T-g 10.0.9.10
expect_ping "gen -> B's host" $T-g 10.0.9.20
expect_ping "B's host -> gen" $T-b 10.0.0.10
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'

section "switch A returns with two links to B's one: the bundle moves back"
flaps() { api "$SOCK" "http://x/v1/state/interfaces/bond0" | python3 -c 'import sys, json; print(json.load(sys.stdin)["result"].get("flaps", 0))' 2>/dev/null; }
FL0=$(flaps)
ip -n $T-a link set m0 up; ip -n $T-a link set m1 up
expect_eventually "${T}m0 and ${T}m1 distributing with A, ${T}m2 standby again" 20 with_a
standby_m2 "A back"
# Routing follows the bundle, damped once at the bond. The move from B to A
# leaves a moment with no member distributing (${T}m2 leaves the bundle
# before A's links have synchronized), so the bond was not eligible, and it
# is again only after the up hold. Measure the spread once it is.
expect_eventually "bond0 is eligible again, after the up hold" 4 bond_oper_is "$SOCK" bond0 True/
info "bond0 eligibility transitions over the move: $FL0 -> $(flaps)"
spread $T-g 10.0.0.10 10.0.9.10 $T-a m0 m1
[ "$SPREAD_SUM" -eq 192 ] && [ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && pass "192 packets to A's host, over both of A's links (${SPREAD[0]} + ${SPREAD[1]})" || fail "to A: m0=${SPREAD[0]} m1=${SPREAD[1]}"
expect_ping "A's host -> gen" $T-a 10.0.0.10
expect_noping "gen -> B's host is cut off again" $T-g 10.0.9.20

section "counters"
[ "$(F m0 rxBad)$(F m1 rxBad)$(F m2 rxBad)" = 000 ] && pass "no bad frames on any member" || fail "rxBad $(F m0 rxBad) $(F m1 rxBad) $(F m2 rxBad)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi
finish
