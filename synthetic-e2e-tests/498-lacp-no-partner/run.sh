#!/usr/bin/env bash
# 498 - An LACP bond with nobody to bundle with carries nothing.
#
#   gen 10.0.0.10 -- e498i Teraplane +-- e498m0 ==== m0 --+ a Linux bond that is,
#                     bond0 10.0.9.1 +-- e498m1 ==== m1 --+ in turn: static, LACP,
#                                                           static again, LACP passive
#
# There is no fallback to a static bundle. A partner that does not answer LACP
# may be the wrong device, or two devices; sending to it on the strength of
# link state alone is what LACP is configured to prevent. So:
#
# 1. Facing a static port channel, both members stay out: nothing is forwarded
#    in either direction, what arrives is counted, and the only frames
#    Teraplane puts on the links are LACPDUs. Routing follows the bundle: a
#    bond no partner agreed to is not eligible (operReason lacp), so its
#    subnet leaves the FIB and a packet for it is dropped as no-route before
#    any ARP request is made. (Before link-follow the subnet stayed routed and
#    Teraplane's own ARP requests were refused at the members, counted as
#    lacp-not-distributing; that counter is now never reached here.)
# 2. The partner turns LACP on: the bundle forms.
# 3. The partner turns it off again: the bundle is given up.
# 4. Both ends passive: neither speaks, no bundle. Teraplane is set to active
#    by commit, and the bundle forms.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e498
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology"
nsadd $T-g; nsadd $T-s
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
mlink ${T}m0 $T-s m0
mlink ${T}m1 $T-s m1
kbond_static $T-s bond0 10.0.9.10/24 m0 m1
innns $T-s ip route add default via 10.0.9.1
conf() {
	cat >"$RUNDIR/$1.conf" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; $2 } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
CONF
}
conf teraplane "lacp active;"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
PM0=$(cat /sys/class/net/${T}m0/address); PM1=$(cat /sys/class/net/${T}m1/address)
BMAC=$(lacp_field "$SOCK" bond0 - mac)

F() { lacp_field "$SOCK" bond0 ${T}$1 $2; }
both_bundled() {
	lacp_is "$SOCK" bond0 ${T}m0 state distributing && lacp_is "$SOCK" bond0 ${T}m1 state distributing &&
		kbond_bundled $T-s bond0 m0 && kbond_bundled $T-s bond0 m1
}
whole() {
	expect_eventually "$1: both members in the bundle at both ends" 15 both_bundled
	expect_eventually "$1: bond0 is eligible again, after the up hold" 4 bond_oper_is "$SOCK" bond0 True/
	expect_ping "$1: gen -> host" $T-g 10.0.9.10
	spread $T-g 10.0.0.10 10.0.9.10 $T-s m0 m1
	[ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && [ "$SPREAD_SUM" -eq 192 ] && pass "$1: 192 packets, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "$1: m0=${SPREAD[0]} m1=${SPREAD[1]}"
	expect_ping "$1: host -> gen" $T-s 10.0.0.10
}
FRESH=50
no_partner() { lacp_is "$SOCK" bond0 ${T}m0 receive defaulted && lacp_is "$SOCK" bond0 ${T}m1 receive defaulted; }
# closed <what> : no bundle, and nothing gets through. While gen and the host
# both try, everything Teraplane puts on the member links is captured: it may
# send LACPDUs there and nothing else.
closed() {
	local m c0 c1 d0 t0 other n
	for m in m0 m1; do
		[ "$(F $m state)/$(F $m up)" = detached/false ] && pass "$1: ${T}$m is detached and out of the load-balance set" || fail "$1: ${T}$m $(F $m state), up=$(F $m up)"
	done
	[ "$(F m0 flags)" = AFG---d- ] && pass "$1: flags AFG---d-: asking, no partner heard" || fail "$1: ${T}m0 flags [$(F m0 flags)]"
	expect_eventually "$1: bond0 is not eligible, and says it is LACP" 3 bond_oper_is "$SOCK" bond0 False/lacp
	routes_lack "$SOCK" 10.0.9.0/24 && pass "$1: the bond's subnet 10.0.9.0/24 is withdrawn" || fail "$1: 10.0.9.0/24 is still in the FIB with no bundle"
	d0=$(lacp_drops "$SOCK"); t0=$(lacp_drops "$SOCK" tx); r0=$(drop_count "$SOCK" no-route)
	capture $T-s m0 "ether src $PM0 or ether src $PM1 or ether src $BMAC" "$RUNDIR/c0.pcap"; c0=$_CAP_PID
	capture $T-s m1 "ether src $PM0 or ether src $PM1 or ether src $BMAC" "$RUNDIR/c1.pcap"; c1=$_CAP_PID
	expect_noping "$1: gen -> host does not pass" $T-g 10.0.9.10
	expect_noping "$1: host -> gen does not pass" $T-s 10.0.0.10
	# An address on the bond's subnet that Teraplane has never resolved. With
	# the subnet withdrawn there is no route to it: it is dropped as no-route,
	# and no ARP request is made for it (the wire check below).
	FRESH=$((FRESH + 1))
	innns $T-g ping -c 2 -i 0.3 -W 1 10.0.9.$FRESH >/dev/null 2>&1
	kill $c0 $c1 2>/dev/null; wait $c0 $c1 2>/dev/null
	n=$(($(lacp_drops "$SOCK") - d0))
	[ "$n" -gt 0 ] && pass "$1: what the host sent was refused and counted (drop lacp-not-collecting +$n)" || fail "$1: lacp-not-collecting did not rise"
	n=$(($(drop_count "$SOCK" no-route) - r0))
	[ "$n" -gt 0 ] && pass "$1: the packets for the bond's subnet found no route (drop no-route +$n): the check below saw them tried" || fail "$1: no-route did not rise: the check below saw no attempt to send"
	n=$(($(lacp_drops "$SOCK" tx) - t0))
	[ "$n" -eq 0 ] && pass "$1: nothing was routed into the bond to be refused there (lacp-not-distributing +0)" || fail "$1: lacp-not-distributing rose by $n: something was routed into a bond that is not eligible"
	other=$(($(tcpdump -n -e -r "$RUNDIR/c0.pcap" not ether proto 0x8809 2>/dev/null | wc -l) + $(tcpdump -n -e -r "$RUNDIR/c1.pcap" not ether proto 0x8809 2>/dev/null | wc -l)))
	n=$(($(tcpdump -n -r "$RUNDIR/c0.pcap" ether proto 0x8809 2>/dev/null | wc -l) + $(tcpdump -n -r "$RUNDIR/c1.pcap" ether proto 0x8809 2>/dev/null | wc -l)))
	[ "$other" -eq 0 ] && pass "$1: wire: Teraplane put nothing but LACPDUs on the member links ($n of them)" || {
		fail "$1: wire: $other frames from Teraplane that are not LACPDUs"
		tcpdump -n -e -r "$RUNDIR/c0.pcap" not ether proto 0x8809 2>/dev/null | head -3 | sed 's/^/    m0: /'
		tcpdump -n -e -r "$RUNDIR/c1.pcap" not ether proto 0x8809 2>/dev/null | head -3 | sed 's/^/    m1: /'
	}
}

section "1. the partner is a static port channel: no bundle"
expect_eventually "both members give up waiting for a partner (receive state defaulted)" 8 no_partner
closed "static partner"
rc "$SOCK" show bonds 2>&1 | sed 's/^/    /'
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/a.pcap"; sleep 5; stop_capture
A=$(python3 "$LACPDUMP" "$RUNDIR/a.pcap" "$PM0")
n=$(grep -c . <<<"$A")
[ "$n" -ge 4 ] && [ "$n" -le 7 ] && pass "wire: an active Teraplane keeps asking, one LACPDU a second ($n in 5 s)" || fail "wire: $n LACPDUs in 5 s"
bad=$(awk '$5 !~ /,AFG---d-$/ || $6 !~ /^partner=0,00:00:00:00:00:00,0,0,0,/' <<<"$A" | wc -l)
[ "$bad" -eq 0 ] && pass "wire: each says AFG---d- and names no partner" || { fail "wire: $bad LACPDUs say otherwise"; head -3 <<<"$A" | sed 's/^/    /'; }

section "2. the partner turns LACP on: the bundle forms"
kbond_del $T-s bond0
kbond $T-s bond0 10.0.9.10/24 "lacp_rate fast" m0 m1
innns $T-s ip route add default via 10.0.9.1
whole "partner speaks LACP"

section "3. the partner turns LACP off again: the bundle is given up"
kbond_del $T-s bond0
kbond_static $T-s bond0 10.0.9.10/24 m0 m1
innns $T-s ip route add default via 10.0.9.1
expect_eventually "both members are back to no partner" 12 no_partner
closed "static again"

section "4. both ends passive: nobody speaks"
conf passive "lacp passive;"
rc "$SOCK" config load "$RUNDIR/passive.conf" >/dev/null 2>&1
expect_ok "commit: lacp passive" rc "$SOCK" commit
kbond_del $T-s bond0
kbond $T-s bond0 10.0.9.10/24 "lacp_rate fast lacp_active off" m0 m1
innns $T-s ip route add default via 10.0.9.1
sleep 4   # the links came back; a passive end that was going to speak has
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/p.pcap"; sleep 5; stop_capture
n=$(python3 "$LACPDUMP" "$RUNDIR/p.pcap" | grep -c .)
[ "$n" -eq 0 ] && pass "wire: no LACPDU from either end in 5 s" || { fail "wire: $n LACPDUs between two passive ends"; python3 "$LACPDUMP" "$RUNDIR/p.pcap" | head -4 | sed 's/^/    /'; }
[ "$(F m0 state)$(F m1 state)" = detacheddetached ] && [ "$(F m0 up)$(F m1 up)" = falsefalse ] && pass "no bundle: both members detached" || fail "m0 $(F m0 state), m1 $(F m1 state)"
[ "$(F m0 flags)" = -FG---d- ] && pass "flags -FG---d-: passive, no partner heard" || fail "${T}m0 flags [$(F m0 flags)]"
expect_noping "nothing passes" $T-g 10.0.9.10

section "   Teraplane is set to active: the bundle forms"
conf active "lacp active;"
rc "$SOCK" config load "$RUNDIR/active.conf" >/dev/null 2>&1
expect_ok "commit: lacp active" rc "$SOCK" commit
whole "one active end is enough"
case "$(F m0 partner.flags)" in -*) pass "the partner is still passive ($(F m0 partner.flags)): it answers because Teraplane asks";; *) fail "partner flags [$(F m0 partner.flags)]";; esac

section "counters"
[ "$(F m0 rxBad)$(F m1 rxBad)" = 00 ] && pass "no bad frames on either member" || fail "rxBad $(F m0 rxBad) $(F m1 rxBad)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi
finish
