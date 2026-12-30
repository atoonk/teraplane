#!/usr/bin/env bash
# 495 - An LACP member fails three ways, and comes back from each.
#
#   gen 10.0.0.10 -- e495i Teraplane +-- e495m0 ==== m0 --+ kernel bond0 (802.3ad)
#                     bond0 10.0.9.1 +-- e495m1 ==== m1 --+ 10.0.9.10
#
# 1. The link goes down. The member stops carrying traffic at the next link
#    poll. It keeps its place and its partner (mux state attached, as the
#    standard has it), so it rejoins without the aggregate wait.
# 2. The link stays up but the partner's LACPDUs stop arriving (a failed
#    transceiver, a media converter in the path, the partner's control plane
#    stuck). Carrier says nothing; only LACP can tell. The member stops
#    sending after the 3 s timeout and leaves the bundle after 3 s more.
# 3. The link stays up but the partner stops hearing Teraplane. The partner
#    says so in its own LACPDUs, and Teraplane stops sending to it.
#
# In each case the other member keeps carrying everything, and in each case
# the lab removes the fault and holds the bundle to coming back whole.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e495
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology"
nsadd $T-g; nsadd $T-s
vlink ${T}i $T-g eth0
innns $T-g ip addr add 10.0.0.10/24 dev eth0; innns $T-g ip route add default via 10.0.0.1
mlink ${T}m0 $T-s m0
mlink ${T}m1 $T-s m1
kbond $T-s bond0 10.0.9.10/24 "lacp_rate fast" m0 m1
innns $T-s ip route add default via 10.0.9.1
cat >"$RUNDIR/teraplane.conf" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}i  { driver afpacket; address 10.0.0.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; lacp active; } address 10.0.9.1/24; }
}
routing {
    table main {
    }
}
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

F() { lacp_field "$SOCK" bond0 ${T}$1 $2; }
both_bundled() {
	lacp_is "$SOCK" bond0 ${T}m0 state distributing && lacp_is "$SOCK" bond0 ${T}m1 state distributing &&
		kbond_bundled $T-s bond0 m0 && kbond_bundled $T-s bond0 m1
}
# only_m0 <what> : every flow goes over m0, none is lost, and the path works both ways.
# (Counted on the partner's bond as well as on m0: nothing reached it another way.)
only_m0() {
	# m1 is watched too when it can be (tcpdump refuses a device that is down).
	local m1=()
	[ "$(innns $T-s cat /sys/class/net/m1/operstate 2>/dev/null)" = up ] && m1=(m1)
	spread $T-g 10.0.0.10 10.0.9.10 $T-s m0 bond0 "${m1[@]}"
	if [ "${SPREAD[0]}" -eq 192 ] && [ "${SPREAD[1]}" -eq 192 ] && [ "${SPREAD[2]:-0}" -eq 0 ]; then
		pass "$1: all 192 packets arrived, every one over m0"
	else
		fail "$1: m0=${SPREAD[0]} m1=${SPREAD[2]:-unwatched}, ${SPREAD[1]} arrived on the bond; want 192 over m0, 0 over m1, 192 arrived"
		printf '    %s\n' "${SPREAD_STATS[@]}"
		echo "    source ports on m0: $(tcpdump -n -r "$RUNDIR/spread.m0.pcap" 2>/dev/null | sed -n 's/.* 10\.0\.0\.10\.\([0-9]*\) > .*/\1/p' | sort -un | sed -n '1p;$p' | tr '\n' ' ')"
	fi
	expect_ping "$1: gen -> host" $T-g 10.0.9.10
	expect_ping "$1: host -> gen" $T-s 10.0.0.10
}
# whole <what> : both members carry traffic again.
whole() {
	expect_eventually "$1: both members are back in the bundle at both ends" 15 both_bundled
	expect_ping "$1: gen -> host" $T-g 10.0.9.10
	spread $T-g 10.0.0.10 10.0.9.10 $T-s m0 m1
	[ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && [ "$SPREAD_SUM" -eq 192 ] && pass "$1: 192 packets, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "$1: m0=${SPREAD[0]} m1=${SPREAD[1]} (${SPREAD_STATS[*]})"
	expect_ping "$1: host -> gen" $T-s 10.0.0.10
}

section "the bundle forms"
whole "at start"

section "1. a member's link goes down"
ip -n $T-s link set m1 down
expect_eventually "${T}m1 is out of the load-balance set within a second" 1 lacp_is "$SOCK" bond0 ${T}m1 up false
[ "$(F m1 receive)" = port-disabled ] && pass "${T}m1 receive state: port-disabled" || fail "${T}m1 receive state [$(F m1 receive)]"
case "$(F m1 flags)" in ????--*) pass "${T}m1 flags $(F m1 flags): neither collecting nor distributing";; *) fail "${T}m1 flags [$(F m1 flags)]";; esac
expect_show "show bonds says the link is down" "$SOCK" "${T}m1 +attached \(link down\)" -- show bonds
[ "$(F m0 state)" = distributing ] && pass "${T}m0 is still distributing" || fail "${T}m0 state [$(F m0 state)]"
only_m0 "link down"
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'

section "   the link returns"
ip -n $T-s link set m1 up
whole "link back"

section "2. the partner goes silent on a member whose link stays up"
E0=$(F m1 expiries)
capture $T-s m1 "ether proto 0x8809" "$RUNDIR/silent.pcap"; CAPS=$_CAP_PID
innns $T-s tc qdisc add dev m1 clsact
innns $T-s tc filter add dev m1 egress protocol 0x8809 matchall action drop
T0=$(date +%s.%N)
expect_eventually "${T}m1 stops sending once the partner has been silent for 3 s" 6 lacp_is "$SOCK" bond0 ${T}m1 up false
dt=$(echo "$(date +%s.%N) - $T0" | bc)
awk -v d="$dt" 'BEGIN { exit !(d >= 1.8 && d <= 4.5) }' && pass "that took ${dt}s (the short timeout is 3 s, counted from the last LACPDU heard)" || fail "that took ${dt}s, want about 3"
[ "$(cat /sys/class/net/${T}m1/carrier)" = 1 ] && pass "the link itself never went down" || fail "carrier dropped: the lab did not test what it claims"
expect_eventually "${T}m1 then gives the partner up: receive state defaulted, detached" 6 lacp_is "$SOCK" bond0 ${T}m1 receive defaulted
[ "$(F m1 state)" = detached ] && pass "${T}m1 is detached" || fail "${T}m1 state [$(F m1 state)]"
case "$(F m1 flags)" in *d*) pass "${T}m1 flags $(F m1 flags): no partner heard";; *) fail "${T}m1 flags [$(F m1 flags)]";; esac
[ "$(F m1 expiries)" = $((E0 + 1)) ] && pass "the timeout is counted once (EXPIRED $((E0 + 1)))" || fail "expiries $(F m1 expiries), want $((E0 + 1))"
[ "$(F m0 state)" = distributing ] && [ "$(F m0 expiries)" = 0 ] && pass "${T}m0 never noticed" || fail "${T}m0: state $(F m0 state), expiries $(F m0 expiries)"
if kbond_bundled $T-s bond0 m1; then fail "the kernel still has m1 in its bundle"; else pass "the kernel took m1 out too: Teraplane's LACPDUs told it"; fi
only_m0 "partner silent"
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'
# What Teraplane said on the wire while this happened.
kill $CAPS 2>/dev/null; wait $CAPS 2>/dev/null
PM=$(cat /sys/class/net/${T}m1/address)
mine=$(python3 "$LACPDUMP" "$RUNDIR/silent.pcap" "$PM")
echo "$mine" | awk '{ print "    " $1, $5 }' | uniq -f1 | head -8
grep -q "actor=[^ ]*,AFG....e " <<<"$mine" && pass "wire: Teraplane signalled the timeout (expired set) before giving up" || fail "wire: no LACPDU with expired set"
last=$(tail -1 <<<"$mine")
grep -q "actor=[^ ]*,AFG---d- " <<<"$last" && pass "wire: its last LACPDU is out of sync, not collecting, defaulted" || fail "wire: last LACPDU: $last"

section "   the partner speaks again"
innns $T-s tc qdisc del dev m1 clsact
whole "partner back"
[ "$(F m1 expiries)" = $((E0 + 1)) ] && pass "no further timeout on ${T}m1" || fail "expiries $(F m1 expiries)"

section "3. the partner stops hearing Teraplane on a member"
innns $T-s tc qdisc add dev m1 clsact
innns $T-s tc filter add dev m1 ingress protocol 0x8809 matchall action drop
expect_eventually "${T}m1 stops sending when the partner reports it is out of sync" 8 lacp_is "$SOCK" bond0 ${T}m1 up false
[ "$(F m1 receive)" = current ] && pass "${T}m1 still hears the partner (receive state current): it acted on what the partner said" || fail "${T}m1 receive state [$(F m1 receive)]"
# The partner first says it is no longer collecting (Teraplane stops sending,
# above), then gives Teraplane up: no bundle is left on this link. Teraplane
# gets there one of two ways, and which one is the partner's timing: it is
# told (the partner's next LACPDU names nobody), or it is told nothing more
# (a partner with no partner sends every 30 s) and times the partner out
# itself. So the number of timeouts counted here is not asserted.
no_bundle_m1() { case "$(F m1 state)" in attached|waiting|detached) return 0;; esac; return 1; }
expect_eventually "${T}m1 stops collecting once the partner has given Teraplane up" 8 no_bundle_m1
case "$(F m1 partner.flags)" in ???S*) fail "partner flags $(F m1 partner.flags) still count as in sync";; *) pass "partner flags on ${T}m1: $(F m1 partner.flags) (not in sync with Teraplane)";; esac
case "$(F m1 flags)" in ????--*) pass "${T}m1 flags $(F m1 flags): Teraplane no longer says it collects or distributes there";; *) fail "${T}m1 flags [$(F m1 flags)]";; esac
[ "$(F m0 state)" = distributing ] && pass "${T}m0 is still distributing" || fail "${T}m0 state [$(F m0 state)]"
only_m0 "partner deaf"
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'

section "   the partner hears again"
innns $T-s tc qdisc del dev m1 clsact
whole "partner hears"

section "counters"
[ "$(F m0 expiries)" = 0 ] && [ "$(F m0 rxBad)" = 0 ] && [ "$(F m1 rxBad)" = 0 ] && pass "no timeout on ${T}m0 in the whole run, no bad frames on either" || fail "m0 expiries $(F m0 expiries), rxBad $(F m0 rxBad)/$(F m1 rxBad)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi
finish
