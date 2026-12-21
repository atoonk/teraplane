#!/usr/bin/env bash
# 500 - LACP between two Teraplanes.
#
# Two routers, each with a bond named bond0 running `lacp active`, cabled to
# each other over two links.
#
#   host A 10.0.0.2 -- e500ia [A] bond0 10.0.9.1 +-- e500a0 ==== e500b0 --+ bond0 10.0.9.2 [B] e500ib -- host B 10.0.1.2
#                                                +-- e500a1 ==== e500b1 --+
#
# A bond's MAC is also its LACP system ID. It was derived from the bond's name
# alone, so two Teraplanes that both called their bond bond0 announced the
# same system: each took the other's LACPDUs for its own, looped back, and no
# bundle formed. The MAC now also depends on the router (the first member's
# own MAC), and this lab is the case that could not work before.
#
# What it holds the pair to:
#   - the two bond0 have different MACs and different LACP system IDs, and
#     neither counts a looped LACPDU;
#   - the bundle forms, each end names the other, and the LACPDUs on the wire
#     say the same;
#   - traffic passes both ways and each end spreads flows over both links;
#   - a link that goes down leaves the bundle at both ends and comes back;
#   - one end turned passive keeps the bundle, and re-forms it after a link
#     bounce (the active end starts, the passive end answers);
#   - a router that is stopped says so: the other takes both links out of
#     use well inside the 3 s timeout, before it has counted one, and sends
#     nothing to it after; restarted, it comes back with the same MAC and the
#     bundle re-forms.
#   - routing follows the bundle: with no partner, the bond is not eligible
#     (operReason lacp), its subnet and the static through it leave the FIB,
#     and traffic for the stopped router is dropped as no-route instead of
#     being routed into the bond and refused there (lacp-not-distributing,
#     which is what this lab counted before link-follow).
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e500
SA="$RUNDIR/$T-a.sock"; SB="$RUNDIR/$T-b.sock"

# mpair <end A> <end B> : a member link with both ends in the root namespace,
# one for each router. The host's kernel sends nothing of its own on either
# (see mlink).
mpair() {
	ip link del "$1" 2>/dev/null
	ip link add "$1" type veth peer name "$2"
	local i
	for i in "$1" "$2"; do
		sysctl -qw "net.ipv6.conf.$i.disable_ipv6=1"
		ip link set "$i" arp off
		ip link set "$i" up
		ethtool -K "$i" tx off rx off >/dev/null 2>&1
	done
	_LINK+=("$1")
}
FA() { lacp_field "$SA" bond0 "${T}$1" "$2"; }
FB() { lacp_field "$SB" bond0 "${T}$1" "$2"; }
bundled() { # <a member> <b member>
	[ "$(FA "$1" state)" = distributing ] && [ "$(FB "$2" state)" = distributing ] &&
		[ "$(FA "$1" up)" = true ] && [ "$(FB "$2" up)" = true ]
}
both_bundled() { bundled a0 b0 && bundled a1 b1; }
# A capture on one end of a link shows what the OTHER router sent: a router's
# own frames are not seen on the interface it sends them from.
both_ways() { # <what> : 192 packets each way, some on each link
	innns $T-ha ping -c1 -W1 10.0.1.2 >/dev/null 2>&1
	spread $T-ha 10.0.0.2 10.0.1.2 root ${T}b0 ${T}b1
	[ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && [ "$SPREAD_SUM" -eq 192 ] &&
		pass "$1: A sent 192 packets, spread over both links (${SPREAD[0]} + ${SPREAD[1]})" || fail "$1: A sent ${SPREAD[0]} + ${SPREAD[1]}, want 192 over both links"
	spread $T-hb 10.0.1.2 10.0.0.2 root ${T}a0 ${T}a1
	[ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && [ "$SPREAD_SUM" -eq 192 ] &&
		pass "$1: B sent 192 packets, spread over both links (${SPREAD[0]} + ${SPREAD[1]})" || fail "$1: B sent ${SPREAD[0]} + ${SPREAD[1]}, want 192 over both links"
}
# The second link is down, and a link that is down cannot be captured on.
only_link0() { # <what> : everything on the first link, nothing lost, both ways
	innns $T-ha ping -c1 -W1 10.0.1.2 >/dev/null 2>&1
	spread $T-ha 10.0.0.2 10.0.1.2 root ${T}b0
	[ "${SPREAD[0]}" -eq 192 ] && pass "$1: A sent all 192 packets on the first link" || fail "$1: ${SPREAD[0]} of A's 192 packets crossed the first link"
	spread $T-hb 10.0.1.2 10.0.0.2 root ${T}a0
	[ "${SPREAD[0]}" -eq 192 ] && pass "$1: B sent all 192 packets on the first link" || fail "$1: ${SPREAD[0]} of B's 192 packets crossed the first link"
}

section "Topology (two routers, a bond0 on each, two links between them)"
nsadd $T-ha; nsadd $T-hb
vlink ${T}ia $T-ha eth0; vlink ${T}ib $T-hb eth0
innns $T-ha ip addr add 10.0.0.2/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-hb ip addr add 10.0.1.2/24 dev eth0; innns $T-hb ip route add default via 10.0.1.1
mpair ${T}a0 ${T}b0
mpair ${T}a1 ${T}b1
# From before either router speaks: what A sends is seen on B's end of a link.
capture root ${T}b0 "ether proto 0x8809" "$RUNDIR/fromA.pcap"; CAPA=$_CAP_PID
capture root ${T}a0 "ether proto 0x8809" "$RUNDIR/fromB.pcap"; CAPB=$_CAP_PID
conf() { # <a|b> <own host net> <own bond address> <other host net> <other bond address> <lacp mode>
	cat <<CONF
system {
    hostname $T-$1;
}
interfaces {
    ${T}i$1 { driver afpacket; address $2.1/24; }
    ${T}${1}0 { driver afpacket; }
    ${T}${1}1 { driver afpacket; }
    bond0  { bond { member ${T}${1}0; member ${T}${1}1; lacp $6; } address $3/24; }
}
routing {
    table main {
        route $4.0/24 { next-hop $5; }
    }
}
CONF
}
conf a 10.0.0 10.0.9.1 10.0.1 10.0.9.2 active >"$RUNDIR/a.conf"
conf b 10.0.1 10.0.9.2 10.0.0 10.0.9.1 active >"$RUNDIR/b.conf"
conf b 10.0.1 10.0.9.2 10.0.0 10.0.9.1 passive >"$RUNDIR/b-passive.conf"
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "router A start"; finish; exit 1; }
PA=$LASTPID; LOGA=$LASTLOG
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "router B start"; finish; exit 1; }
PB=$LASTPID

section "two bonds with one name are two systems"
MA=$(lacp_field "$SA" bond0 - mac); MB=$(lacp_field "$SB" bond0 - mac)
SYSA=$(lacp_field "$SA" bond0 - lacp.system); SYSB=$(lacp_field "$SB" bond0 - lacp.system)
info "A bond0 $MA, B bond0 $MB"
[ -n "$MA" ] && [ -n "$MB" ] && [ "$MA" != "$MB" ] && pass "the two bond0 have different MACs ($MA, $MB)" || fail "bond0 MACs: A [$MA], B [$MB]"
case "$MA$MB" in 02:bd:*02:bd:*) pass "both are locally administered addresses in 02:bd" ;; *) fail "unexpected bond MAC prefix: $MA $MB" ;; esac
[ "$SYSA" = "$MA" ] && [ "$SYSB" = "$MB" ] && pass "each bond's LACP system ID is its MAC" || fail "system IDs: A [$SYSA], B [$SYSB]"

section "the bundle forms"
expect_eventually "both links are distributing at both ends" 15 both_bundled
info "bundle formed ${WAIT_ELAPSED_MS} ms after the wait began"
rc "$SA" show bonds 2>/dev/null | sed 's/^/    A: /'
rc "$SB" show bonds 2>/dev/null | sed 's/^/    B: /'
for i in 0 1; do
	[ "$(FA a$i partner.system)" = "$MB" ] && pass "A's partner on ${T}a$i is B's bond0 ($MB)" || fail "A's partner on ${T}a$i is [$(FA a$i partner.system)], want $MB"
	[ "$(FB b$i partner.system)" = "$MA" ] && pass "B's partner on ${T}b$i is A's bond0 ($MA)" || fail "B's partner on ${T}b$i is [$(FB b$i partner.system)], want $MA"
	# "distributing" is each end's own state; the LACPDU that tells the other
	# so may still be on its way.
	agreed() { [ "$(FA a$i flags)" = "AFGSCD--" ] && [ "$(FA a$i partner.flags)" = "AFGSCD--" ] && [ "$(FB b$i flags)" = "AFGSCD--" ] && [ "$(FB b$i partner.flags)" = "AFGSCD--" ]; }
	expect_eventually "link $i: AFGSCD-- on both ends, and each sees the same of the other" 3 agreed ||
		info "link $i flags: A $(FA a$i flags)/$(FA a$i partner.flags), B $(FB b$i flags)/$(FB b$i partner.flags)"
	loops=$(( $(FA a$i rxLoop) + $(FB b$i rxLoop) ))
	[ "$loops" -eq 0 ] && pass "link $i: neither end took an LACPDU for its own" || fail "link $i: $loops LACPDUs counted as looped back"
done

section "traffic over the bundle, both ways"
expect_ping "host A -> host B" $T-ha 10.0.1.2
expect_ping "host B -> host A" $T-hb 10.0.0.2
both_ways "bundled"

section "the wire: what each router sent on the first link"
sleep 3   # a few periodic LACPDUs in steady state
kill $CAPA $CAPB 2>/dev/null; wait $CAPA $CAPB 2>/dev/null
check_wire() { # <who> <pcap> <own bond MAC> <partner bond MAC> <own member>
	local who=$1 all n bad wrong last pm
	pm=$(cat /sys/class/net/$5/address)
	all=$(python3 "$LACPDUMP" "$2")
	echo "$all" | sed -n '1,6p' | sed "s/^/    $who: /"
	n=$(grep -c . <<<"$all")
	[ "$n" -ge 4 ] && pass "$who sent $n LACPDUs on the link" || fail "$who sent $n LACPDUs"
	bad=$(grep -c "MALFORMED\|OTHER" <<<"$all")
	[ "$bad" -eq 0 ] && pass "$who: every one is a well-formed LACPDU" || fail "$who: $bad malformed frames"
	wrong=$(grep -vc "^[0-9.]* $pm len=124 v1 actor=32768,$3," <<<"$all")
	[ "$wrong" -eq 0 ] && pass "$who: all from the member's MAC $pm, with system 32768 $3" || fail "$who: $wrong LACPDUs with another source or system"
	# never in sync, collecting or distributing before it has a partner
	early=$(awk '$6 ~ /^partner=[0-9]+,00:00:00:00:00:00,/ { split($5, a, ","); if (a[6] ~ /[SCD]/) n++ } END { print n + 0 }' <<<"$all")
	[ "$early" -eq 0 ] && pass "$who never claimed sync before it had heard the other" || fail "$who: $early LACPDUs claim S, C or D with no partner"
	last=$(tail -1 <<<"$all")
	grep -q "actor=32768,$3,[0-9]*,32768,[0-9]*,AFGSCD-- partner=32768,$4,[0-9]*,32768,[0-9]*,AFGSCD-- " <<<"$last" &&
		pass "$who's last LACPDU: itself AFGSCD--, and its partner $4 AFGSCD--" || fail "$who's last LACPDU: $last"
}
check_wire A "$RUNDIR/fromA.pcap" "$MA" "$MB" ${T}a0
check_wire B "$RUNDIR/fromB.pcap" "$MB" "$MA" ${T}b0

section "a link goes down, and comes back"
ip link set ${T}a1 down
gone() { [ "$(FA a1 up)" = false ] && [ "$(FB b1 up)" = false ]; }
expect_eventually "the second link is out of the load-balance set at both ends" 5 gone
info "out of both sets in ${WAIT_ELAPSED_MS} ms"
only_link0 "one link down"
ip link set ${T}a1 up
expect_eventually "link up again: both links distributing at both ends" 15 both_bundled
info "back in the bundle ${WAIT_ELAPSED_MS} ms after the link came up"
both_ways "link restored"

section "B turned passive, live"
rc "$SB" config load "$RUNDIR/b-passive.conf" >/dev/null 2>&1; rc "$SB" commit >/dev/null 2>&1
expect_eventually "B says passive" 5 lacp_is "$SB" bond0 - lacp.mode passive
passive_seen() { [ "$(FA a0 partner.flags)" = "-FGSCD--" ] && [ "$(FA a1 partner.flags)" = "-FGSCD--" ]; }
expect_eventually "A sees a passive partner that is still in the bundle (-FGSCD--)" 5 passive_seen
both_bundled && pass "the bundle stayed up through the change" || fail "the bundle did not survive the change"
[ "$(lacp_field "$SB" bond0 - mac)" = "$MB" ] && pass "B's bond MAC is unchanged ($MB)" || fail "B's bond MAC changed to $(lacp_field "$SB" bond0 - mac)"
ip link set ${T}a1 down
expect_eventually "second link down: out of both sets" 5 gone
ip link set ${T}a1 up
expect_eventually "second link up: the active end starts, the passive end answers, the bundle re-forms" 15 both_bundled
both_ways "active to passive"

section "router B stops"
NTX0=$(lacp_drops "$SA" tx); NR0=$(drop_count "$SA" no-route)
EXP0="$(FA a0 expiries) $(FA a1 expiries)"
a_gave_up() { [ "$(FA a0 up)" = false ] && [ "$(FA a1 up)" = false ]; }
T0=$(date +%s%N)
kill -TERM "$PB" 2>/dev/null
# B's last LACPDU on each link says it is out. Without it A would find out by
# the timeout, 3 s later: 1.5 s is the bound that tells the two apart.
expect_eventually "A takes both links out of the load-balance set" 1.5 a_gave_up
info "A stopped sending to the stopping router $(( ($(date +%s%N) - T0) / 1000000 )) ms after the signal"
[ "$(FA a0 expiries) $(FA a1 expiries)" = "$EXP0" ] && pass "because B said so, not by a timeout (A's expiries still $EXP0)" || fail "A timed B out: expiries $EXP0, then $(FA a0 expiries) $(FA a1 expiries)"
case "$(FA a0 partner.flags)$(FA a1 partner.flags)" in
*S*|*C*|*D*) fail "A's last word from B: $(FA a0 partner.flags) $(FA a1 partner.flags)" ;;
*) pass "A's last word from B is out of sync, not collecting, not distributing ($(FA a0 partner.flags))" ;;
esac
wait_for 10 bash -c "! kill -0 $PB 2>/dev/null" || fail "router B did not exit"
defaulted() { case "$(FA a0 flags)$(FA a1 flags)" in AFG---d-AFG---d-) return 0 ;; esac; return 1; }
expect_eventually "A's members end with no partner (AFG---d-)" 10 defaulted
[ "$(FA a0 expiries)" -ge 1 ] && [ "$(FA a1 expiries)" -ge 1 ] && pass "A counted the timeout on both links once B had been silent for it" || fail "A's timeout counts: $(FA a0 expiries), $(FA a1 expiries)"
expect_eventually "A's bond0 is not eligible, and says it is LACP" 3 bond_oper_is "$SA" bond0 False/lacp
routes_lack "$SA" 10.0.9.0/24 && routes_lack "$SA" 10.0.1.0/24 && pass "A withdrew the bond's subnet and the static through it" || { fail "A still routes into the bond with no partner"; rc "$SA" show routes 2>/dev/null | sed 's/^/    /'; }
innns $T-ha ping -c3 -i 0.2 -W1 10.0.1.2 >/dev/null 2>&1
NTX1=$(lacp_drops "$SA" tx); NR1=$(drop_count "$SA" no-route)
[ "$NR1" -gt "$NR0" ] && pass "what A would have sent to B finds no route and is counted (no-route $NR0 -> $NR1)" || { fail "no-route did not rise ($NR0 -> $NR1)"; rc "$SA" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^drop|^error" | sed 's/^/    /'; }
[ "$NTX1" -eq "$NTX0" ] && pass "nothing was routed into the bond to be refused there (lacp-not-distributing $NTX0 -> $NTX1)" || fail "lacp-not-distributing rose ($NTX0 -> $NTX1): A routed into a bond that is not eligible"
capture root ${T}b0 "" "$RUNDIR/dead.pcap"
innns $T-ha ping -c3 -i 0.2 -W1 10.0.1.2 >/dev/null 2>&1
sleep 2.2
stop_capture
nl=$(python3 "$LACPDUMP" "$RUNDIR/dead.pcap" | grep -c .)
nall=$(tcpdump -n -r "$RUNDIR/dead.pcap" 2>/dev/null | wc -l)
[ "$nl" -ge 1 ] && [ "$nall" -eq "$nl" ] && pass "on the wire A sends its LACPDUs ($nl) and nothing else" || { fail "A sent $nall frames, $nl of them LACPDUs"; tcpdump -e -n -r "$RUNDIR/dead.pcap" 2>/dev/null | grep -v 0x8809 | head -5 | sed 's/^/    /'; }

section "router B starts again"
rm -f "$SB"
start_teraplane "$RUNDIR/b-passive.conf" "$SB" || { fail "router B restart"; finish; exit 1; }
PB=$LASTPID
MB2=$(lacp_field "$SB" bond0 - mac)
[ "$MB2" = "$MB" ] && pass "B has the same bond MAC after the restart ($MB)" || fail "B's bond MAC changed across the restart: $MB, then $MB2"
expect_eventually "the bundle re-forms" 15 both_bundled
expect_eventually "A's bond0 is eligible again, after the up hold" 4 bond_oper_is "$SA" bond0 True/
info "bundle back ${WAIT_ELAPSED_MS} ms after B answered its socket"
expect_ping "host A -> host B" $T-ha 10.0.1.2
both_ways "after the restart"

section "healthy"
for s in "$SA" "$SB"; do
	if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero ($s)"; else pass "panics counter is zero"; fi
done
kill -0 "$PA" 2>/dev/null && kill -0 "$PB" 2>/dev/null && pass "both routers are still running" || fail "a router exited"
finish
