#!/usr/bin/env bash
# 514 - two Teraplanes with min-links, and a link that loses its LACPDUs.
#
# Two routers, a bond0 on each: `lacp active`, the slow rate, min-links 2.
# The second link runs through a box in the middle that can drop LACPDUs in
# both directions while the link stays up, as a switch or a media converter
# between the two can.
#
#   [A] bond0 10.0.9.1 +-- e514a0 ================== e514b0 --+ bond0 10.0.9.2 [B]
#                      +-- e514a1 == x1 (middle) y1 == e514b1 --+
#
# The LACPDUs stop just after each end has first heard the other on that
# link, while the bundle is forming, and flow again nine seconds later. Each
# end is left with a partner on the link that last said "out of sync", and
# with min-links 2 each is out of sync itself for as long as it counts that
# link out. Neither may decide from that old word that the other refuses the
# link: both would wait for the other for good.
#
# What the lab holds the pair to: once the LACPDUs flow again the bundle
# forms on both links at both ends, and traffic passes.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e514
SA="$RUNDIR/$T-a.sock"; SB="$RUNDIR/$T-b.sock"

quiet() { # <interface> : the host's kernel sends nothing of its own on it
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"
	ip link set "$1" arp off
	ip link set "$1" up
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
}
pair() { # <end> <other end>
	ip link del "$1" 2>/dev/null
	ip link add "$1" type veth peer name "$2"
	quiet "$1"; quiet "$2"
	_LINK+=("$1")
}
FA() { lacp_field "$SA" bond0 "${T}$1" "$2"; }
FB() { lacp_field "$SB" bond0 "${T}$1" "$2"; }
bundled() { [ "$(FA "$1" state)" = distributing ] && [ "$(FB "$2" state)" = distributing ]; }
both_bundled() { bundled a0 b0 && bundled a1 b1; }
heard_on_link1() { [ "$(FA a1 rxPdus)" -ge 1 ] 2>/dev/null && [ "$(FB b1 rxPdus)" -ge 1 ] 2>/dev/null; }

section "Topology (two routers, two links, a middle box on the second)"
pair ${T}a0 ${T}b0
pair ${T}a1 ${T}x1
pair ${T}b1 ${T}y1
# The middle: everything that arrives on one side leaves on the other.
for p in "x1 y1" "y1 x1"; do
	set -- $p
	tc qdisc add dev ${T}$1 clsact
	tc filter add dev ${T}$1 ingress prio 10 matchall action mirred egress redirect dev ${T}$2
done
cut() { for i in x1 y1; do tc filter add dev ${T}$i ingress prio 1 protocol 0x8809 matchall action drop; done; }
heal() { for i in x1 y1; do tc filter del dev ${T}$i ingress prio 1; done; }
conf() { # <a|b> <bond address>
	cat <<CONF
system {
    hostname $T-$1;
}
interfaces {
    ${T}${1}0 { driver afpacket; }
    ${T}${1}1 { driver afpacket; }
    bond0  { bond { member ${T}${1}0; member ${T}${1}1; lacp active; lacp-rate slow; min-links 2; } address $2/24; }
}
routing {
    table main {
    }
}
CONF
}
conf a 10.0.9.1 >"$RUNDIR/a.conf"
conf b 10.0.9.2 >"$RUNDIR/b.conf"
capture root ${T}x1 "ether proto 0x8809" "$RUNDIR/fromA.pcap"; CAPA=$_CAP_PID
capture root ${T}y1 "ether proto 0x8809" "$RUNDIR/fromB.pcap"; CAPB=$_CAP_PID
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "router A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "router B start"; finish; exit 1; }

section "the LACPDUs on the second link stop as the bundle forms"
if wait_for 10 heard_on_link1; then
	cut
	pass "each end has heard the other on the second link; LACPDUs now dropped both ways"
else
	fail "the ends never heard each other on the second link"
fi
RA0=$(FA a1 rxPdus); RB0=$(FB b1 rxPdus)
sleep 9
RA1=$(FA a1 rxPdus); RB1=$(FB b1 rxPdus)
[ "$RA1" = "$RA0" ] && [ "$RB1" = "$RB0" ] && pass "nine seconds: neither end received an LACPDU there (A $RA1, B $RB1)" || fail "LACPDUs still arrived during the cut: A $RA0 -> $RA1, B $RB0 -> $RB1"
[ "$(cat /sys/class/net/${T}a1/carrier)$(cat /sys/class/net/${T}b1/carrier)" = 11 ] && pass "the link stayed up at both ends" || fail "the link went down"
rc "$SA" show bonds 2>/dev/null | sed 's/^/    A: /'
rc "$SB" show bonds 2>/dev/null | sed 's/^/    B: /'

section "they flow again: the bundle forms"
heal
expect_eventually "both links are distributing at both ends" 100 both_bundled
info "bundle formed ${WAIT_ELAPSED_MS} ms after the LACPDUs returned"
rc "$SA" show bonds 2>/dev/null | sed 's/^/    A: /'
rc "$SB" show bonds 2>/dev/null | sed 's/^/    B: /'
rping() { rc "$SA" ping 10.0.9.2 -count 3 2>/dev/null | grep -qE "[1-9][0-9]* (packets )?received"; }
rc "$SA" ping 10.0.9.2 -count 3 2>&1 | sed 's/^/    /'
expect_eventually "A pings B's bond address over the bundle" 10 rping
kill $CAPA $CAPB 2>/dev/null; wait $CAPA $CAPB 2>/dev/null
NA=$(tcpdump -nr "$RUNDIR/fromA.pcap" 2>/dev/null | wc -l); NB=$(tcpdump -nr "$RUNDIR/fromB.pcap" 2>/dev/null | wc -l)
[ "$NA" -ge 3 ] && [ "$NB" -ge 3 ] && pass "pcap at the middle: both ends kept sending LACPDUs into the link ($NA from A, $NB from B)" || fail "pcap at the middle: $NA LACPDUs from A, $NB from B"

if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
