#!/usr/bin/env bash
# 497 - A bond's LACP settings are changed by commit on a running router.
#
#   gen 10.0.0.10 -- e497i Teraplane +-- e497m0 ==== m0 --+ kernel bond0 (802.3ad)
#                     bond0 10.0.9.1 +-- e497m1 ==== m1 --+ 10.0.9.10
#
# What must not cost the bundle: the rate (fast <-> slow) and active <->
# passive. Both are said in the next LACPDU; the partner and the members stay
# as they are. Held to that with a ping running across each commit, and by the
# members' LACPDU counters, which a rebuilt bundle would start from zero.
#
# What does: the system priority. It is part of the identity the partner
# bundled with, so the bundle is negotiated again under the new one.
#
# min-links takes the bond down when too few members are in the bundle and
# brings it back when enough are. The partner is told: the links that are
# left go out of sync, so it stops sending into a bond that forwards nothing.
#
# Whatever is taken away on purpose (a member, LACP itself, the old system
# priority) is said to the partner in one last LACPDU, so it reacts now and
# not when its timeout runs out. Every change is an event.
#
# And LACP itself goes off and on: a static bond sends no LACPDUs and accepts
# on every member; turning LACP on again forms the bundle.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e497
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
# conf <file tag> <bond settings> : the configuration with those settings in the bond.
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
PM0=$(cat /sys/class/net/${T}m0/address)
BMAC=$(lacp_field "$SOCK" bond0 - mac)
rc "$SOCK" events -filter bond >"$RUNDIR/events.log" 2>&1 & EVPID=$!
_PIDS+=("$EVPID")
# The kernel's own port state: 0x08 in sync, 0x10 collecting, 0x20 distributing.
kernel_sends() { local a; a=$(kbond_member $T-s bond0 "$1" actor-state); [ -n "$a" ] && [ $((a & 0x20)) -ne 0 ]; }
kernel_stopped_m0() { ! kernel_sends m0; }
kernel_stopped() { ! kernel_sends m0 && ! kernel_sends m1; }
# goodbyes <pcap> : Teraplane's LACPDUs on m0 that say "out of sync, not
# collecting, not distributing" while still naming the partner.
goodbyes() { python3 "$LACPDUMP" "$1" "$PM0" | grep -c "actor=[^ ]*,[A-][F-]G----- "; }
event() { sed 's/\x1b\[[0-9;]*m//g' "$RUNDIR/events.log" | grep -qE "$1"; }

F() { lacp_field "$SOCK" bond0 ${T}$1 $2; }
B() { lacp_field "$SOCK" bond0 - $1; }
both_bundled() {
	lacp_is "$SOCK" bond0 ${T}m0 state distributing && lacp_is "$SOCK" bond0 ${T}m1 state distributing &&
		kbond_bundled $T-s bond0 m0 && kbond_bundled $T-s bond0 m1
}
whole() {
	expect_eventually "$1: both members in the bundle at both ends" 15 both_bundled
	expect_ping "$1: gen -> host" $T-g 10.0.9.10
	spread $T-g 10.0.0.10 10.0.9.10 $T-s m0 m1
	[ "${SPREAD[0]}" -gt 0 ] && [ "${SPREAD[1]}" -gt 0 ] && [ "$SPREAD_SUM" -eq 192 ] && pass "$1: 192 packets, spread over both members (${SPREAD[0]} + ${SPREAD[1]})" || fail "$1: m0=${SPREAD[0]} m1=${SPREAD[1]}"
	expect_ping "$1: host -> gen" $T-s 10.0.0.10
}
# apply <file tag> <bond settings> : commit them.
apply() {
	conf "$1" "$2"
	rc "$SOCK" config load "$RUNDIR/$1.conf" >/dev/null 2>&1
	expect_ok "commit: bond { $2 }" rc "$SOCK" commit
}
# in_place <file tag> <bond settings> : commit them under a running ping. The
# bundle must not notice: no ping lost, both members still in it, no timeout,
# and the members' counters carry on from where they were.
in_place() {
	local r0 r1 e pp
	r0=$(F m0 rxPdus); r1=$(F m1 rxPdus); e=$(($(F m0 expiries) + $(F m1 expiries)))
	innns $T-g ping -q -i 0.05 -c 80 -W 1 10.0.9.10 >"$RUNDIR/ping.$1" 2>&1 & pp=$!
	sleep 0.7
	apply "$1" "$2"
	wait $pp
	grep -q ' 0% packet loss' "$RUNDIR/ping.$1" && pass "no ping lost across the commit (80 sent, one every 50 ms)" || fail "pings lost across the commit: $(grep 'packet loss' "$RUNDIR/ping.$1")"
	both_bundled && pass "both members are still in the bundle at both ends" || fail "the bundle changed: m0 $(F m0 state), m1 $(F m1 state)"
	[ "$(F m0 rxPdus)" -ge "$r0" ] && [ "$(F m1 rxPdus)" -ge "$r1" ] && [ $(($(F m0 expiries) + $(F m1 expiries))) -eq "$e" ] &&
		pass "the members were kept: their LACPDU counters carried on, no timeout" || fail "the members were rebuilt or timed out (rx $r0,$r1 -> $(F m0 rxPdus),$(F m1 rxPdus))"
}
# wire <seconds> : capture LACPDUs on the kernel's m0 for that long. Sets
# NT (those from Teraplane's member MAC) and NK (the rest: the kernel's), and
# leaves the decode in WIRE.
wire() {
	capture $T-s m0 "ether proto 0x8809" "$RUNDIR/w.pcap"; local c=$_CAP_PID
	sleep "$1"
	kill $c 2>/dev/null; wait $c 2>/dev/null
	WIRE=$(python3 "$LACPDUMP" "$RUNDIR/w.pcap")
	NT=$(grep -c " $PM0 " <<<"$WIRE"); NK=$(grep -v " $PM0 " <<<"$WIRE" | grep -c .)
}
tflags() { grep " $PM0 " <<<"$WIRE" | tail -1 | sed -E 's/.* actor=[^ ]*,([^, ]*) partner=.*/\1/'; }

section "the bundle forms: lacp active, rate fast by default"
whole "at start"
[ "$(B lacp.mode)/$(B lacp.rate)" = active/fast ] && pass "show bonds: lacp active, rate fast" || fail "show bonds: $(B lacp.mode)/$(B lacp.rate)"
wire 6
[ "$NK" -ge 4 ] && [ "$NK" -le 8 ] && pass "at the fast rate the partner sends an LACPDU a second ($NK in 6 s)" || fail "the partner sent $NK LACPDUs in 6 s"
[ "$(tflags)" = AFGSCD-- ] && pass "wire: Teraplane's flags AFGSCD--" || fail "wire: Teraplane's flags [$(tflags)]"

section "1. rate fast -> slow, in place"
in_place slow "lacp active; lacp-rate slow;"
[ "$(B lacp.rate)" = slow ] && pass "show bonds: rate slow" || fail "show bonds: rate $(B lacp.rate)"
[ "$(F m0 flags)" = A-GSCD-- ] && pass "${T}m0 flags A-GSCD--: the long timeout" || fail "${T}m0 flags [$(F m0 flags)]"
sleep 2   # the partner has read the new flag
wire 6
[ "$(tflags)" = A-GSCD-- ] && pass "wire: Teraplane asks for the slow rate (A-GSCD--)" || fail "wire: Teraplane's flags [$(tflags)]"
[ "$NK" -le 1 ] && pass "the partner slowed down: $NK LACPDUs in 6 s (one every 30 s)" || fail "the partner still sent $NK LACPDUs in 6 s"
[ "$NT" -ge 4 ] && pass "Teraplane still sends one a second: the partner asked for fast ($NT in 6 s)" || fail "Teraplane sent $NT LACPDUs in 6 s"
# The long timeout is 90 s: five seconds of silence, which costs the member
# at the fast rate (lab 495), costs nothing now.
innns $T-s tc qdisc add dev m1 clsact
innns $T-s tc filter add dev m1 egress protocol 0x8809 matchall action drop
sleep 5
both_bundled && [ "$(F m1 expiries)" -eq 0 ] && pass "5 s without the partner's LACPDUs on m1: still in the bundle (the timeout is 90 s now)" || fail "m1 after 5 s of silence: $(F m1 state), expiries $(F m1 expiries)"
innns $T-s tc qdisc del dev m1 clsact

section "   slow -> fast, in place"
in_place fast "lacp active; lacp-rate fast;"
[ "$(B lacp.rate)" = fast ] && pass "show bonds: rate fast" || fail "show bonds: rate $(B lacp.rate)"
sleep 2
wire 6
[ "$(tflags)" = AFGSCD-- ] && pass "wire: Teraplane asks for the fast rate again (AFGSCD--)" || fail "wire: Teraplane's flags [$(tflags)]"
[ "$NK" -ge 4 ] && pass "the partner is back to one a second ($NK in 6 s)" || fail "the partner sent $NK LACPDUs in 6 s"

section "2. active -> passive, in place"
in_place passive "lacp passive;"
[ "$(B lacp.mode)" = passive ] && pass "show bonds: lacp passive" || fail "show bonds: lacp $(B lacp.mode)"
wire 4
[ "$(tflags)" = -FGSCD-- ] && pass "wire: Teraplane says it is passive (-FGSCD--)" || fail "wire: Teraplane's flags [$(tflags)]"
[ "$NT" -ge 2 ] && pass "and keeps answering an active partner ($NT LACPDUs in 4 s)" || fail "a passive Teraplane sent $NT LACPDUs in 4 s to an active partner"
section "   passive -> active, in place"
in_place active "lacp active;"
[ "$(B lacp.mode)" = active ] && [ "$(F m0 flags)" = AFGSCD-- ] && pass "show bonds: lacp active, flags AFGSCD--" || fail "show bonds: $(B lacp.mode), $(F m0 flags)"

section "3. min-links 2: the bond is up only with both members in the bundle"
in_place min2 "lacp active; min-links 2;"
expect_show "show bonds names the threshold" "$SOCK" "bond0: lacp active.*min-links 2" -- show bonds
ip -n $T-s link set m1 down
expect_eventually "one member lost: the bond sends on neither" 3 lacp_is "$SOCK" bond0 ${T}m0 up false
expect_eventually "the partner is told: the kernel stops sending on m0, whose link is fine" 3 kernel_stopped_m0
expect_show "show bonds: ${T}m0 is held, and says why" "$SOCK" "${T}m0 +[a-z]+ \(below min-links\)" -- show bonds
expect_show "show bonds: the bond is down (below min-links)" "$SOCK" "bond0 is down \(below min-links\)" -- show bonds
[ "$(rc "$SOCK" show bonds | sed 's/\x1b\[[0-9;]*m//g' | awk -v m=${T}m0 '$3 == m { print $5 "/" $10; exit }')" = up/no ] && pass "show bonds: ${T}m0 LINK up, IN-USE no" || fail "show bonds LINK/IN-USE for ${T}m0 wrong"
wire 3
[ "$(tflags)" = AFG----- ] && pass "wire: Teraplane's LACPDUs on m0 say out of sync (AFG-----)" || fail "wire: Teraplane's flags on m0 [$(tflags)]"
expect_noping "the bond carries nothing below min-links" $T-g 10.0.9.10
expect_eventually "event: the bond went down (below min-links)" 3 event "bond0.*up.*down \(below min-links\)"
ip -n $T-s link set m1 up
whole "both members back"
section "   min-links removed with one member down: the bond stays up"
apply nomin "lacp active;"
ip -n $T-s link set m1 down
expect_eventually "${T}m1 out of the load-balance set" 3 lacp_is "$SOCK" bond0 ${T}m1 up false
[ "$(F m0 up)" = true ] && pass "${T}m0 still sends" || fail "${T}m0 up=$(F m0 up)"
expect_ping "one member is enough again" $T-g 10.0.9.10
ip -n $T-s link set m1 up
whole "both members back again"

section "4. the system priority changes: the bundle is negotiated again"
[ "$(kbond_member $T-s bond0 m0 partner-system-priority)" = 32768 ] && pass "the partner knows Teraplane as priority 32768" || fail "partner's record: [$(kbond_member $T-s bond0 m0 partner-system-priority)]"
r0=$(F m0 rxPdus)
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/prio.pcap"; PC=$_CAP_PID
apply prio "lacp active; lacp-system-priority 100;"
whole "new priority"
kill $PC 2>/dev/null; wait $PC 2>/dev/null
[ "$(B lacp.systemPriority)" = 100 ] && pass "show bonds: system priority 100" || fail "show bonds: system priority [$(B lacp.systemPriority)]"
expect_eventually "the partner now knows Teraplane as priority 100" 5 test "$(kbond_member $T-s bond0 m0 partner-system-priority)" = 100
[ "$(kbond_member $T-s bond0 m0 partner-system-priority)$(kbond_member $T-s bond0 m1 partner-system-priority)" = 100100 ] && pass "on both members" || fail "partner's record: m0 $(kbond_member $T-s bond0 m0 partner-system-priority), m1 $(kbond_member $T-s bond0 m1 partner-system-priority)"
[ "$(F m0 rxPdus)" -lt "$r0" ] && pass "this one started over: ${T}m0's counters began again ($(F m0 rxPdus) < $r0)" || fail "${T}m0's counters carried on ($r0 -> $(F m0 rxPdus)): the bundle was not renegotiated"
bye=$(python3 "$LACPDUMP" "$RUNDIR/prio.pcap" "$PM0" | grep -c "actor=32768,[^ ]*,AFG----- ")
[ "$bye" -eq 1 ] && pass "wire: the old identity took its leave in one LACPDU (priority 32768, AFG-----)" || fail "wire: $bye leaving LACPDUs under the old priority"
mixed=$(python3 "$LACPDUMP" "$RUNDIR/prio.pcap" "$PM0" | awk '$5 !~ /^actor=(32768|100),/' | wc -l)
last=$(python3 "$LACPDUMP" "$RUNDIR/prio.pcap" "$PM0" | tail -1)
[ "$mixed" -eq 0 ] && grep -q " actor=100,$BMAC,.*,AFGSCD-- " <<<"$last" && pass "wire: Teraplane's LACPDUs carry priority 100, system ID unchanged" || fail "wire: last LACPDU [$last]"

section "5. LACP off: a static bond"
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/off.pcap"; PC=$_CAP_PID
apply static ""
expect_eventually "the partner is told: the kernel stops sending on both members" 2 kernel_stopped
expect_eventually "show bonds has no LACP state for bond0" 3 test -z "$(B lacp.mode)"
kill $PC 2>/dev/null; wait $PC 2>/dev/null
[ "$(goodbyes "$RUNDIR/off.pcap")" -eq 1 ] && pass "wire: one leaving LACPDU on m0 (AFG-----)" || fail "wire: $(goodbyes "$RUNDIR/off.pcap") leaving LACPDUs on m0"
wire 4
[ "$NT" -eq 0 ] && pass "wire: Teraplane sends no LACPDUs" || fail "wire: a static bond sent $NT LACPDUs"
d0=$(lacp_drops "$SOCK")
[ "$(F m0 up)$(F m1 up)" = truetrue ] && pass "both members send: a static bond goes by link state alone" || fail "static bond: m0 up=$(F m0 up), m1 up=$(F m1 up)"
# The partner still runs LACP and now hears nothing, so what it does with its
# members is its own business. What Teraplane owes: it accepts on every member.
innns $T-s python3 - <<PY
from scapy.all import Ether, ARP, sendp
for m in ("m0", "m1"):
    sendp([Ether(dst="ff:ff:ff:ff:ff:ff", src="02:00:00:00:49:07") / ARP(op=1, hwsrc="02:00:00:00:49:07", psrc="10.0.9.77", pdst="10.0.9.1")] * 5, iface=m, verbose=False)
PY
sleep 0.5
[ $(($(lacp_drops "$SOCK") - d0)) -eq 0 ] && pass "frames arriving on either member are accepted: the LACP gate is off" || fail "lacp-not-collecting rose by $(($(lacp_drops "$SOCK") - d0)) on a static bond"

section "   LACP on again: the bundle forms"
apply lacpon "lacp active;"
whole "LACP back"
[ "$(B lacp.systemPriority)" = 32768 ] && pass "with the default system priority again" || fail "system priority [$(B lacp.systemPriority)]"

section "6. a member is taken out of the bond: the partner is told on that link"
conf1() { conf "$1" "$2"; sed -i "s/member ${T}m0; member ${T}m1;/member ${T}m1;/" "$RUNDIR/$1.conf"; }
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/rm.pcap"; PC=$_CAP_PID
conf1 one "lacp active;"
rc "$SOCK" config load "$RUNDIR/one.conf" >/dev/null 2>&1
T0=$(date +%s%N)
expect_ok "commit: ${T}m0 leaves bond0" rc "$SOCK" commit
expect_eventually "the kernel stops sending on m0" 2 kernel_stopped_m0
info "$(( ($(date +%s%N) - T0) / 1000000 )) ms after the commit began (without the LACPDU: 3 s at the fast rate, 90 s at the slow)"
kernel_sends m1 && pass "and goes on sending on m1" || fail "the kernel stopped sending on m1 too"
expect_ping "the bond carries on over the member that is left" $T-g 10.0.9.10
sleep 2
kill $PC 2>/dev/null; wait $PC 2>/dev/null
[ "$(goodbyes "$RUNDIR/rm.pcap")" -eq 1 ] && [ "$(python3 "$LACPDUMP" "$RUNDIR/rm.pcap" "$PM0" | tail -1 | grep -c 'AFG----- ')" -eq 1 ] &&
	pass "wire: one leaving LACPDU on m0, and it is the last Teraplane sent there" || { fail "wire: $(goodbyes "$RUNDIR/rm.pcap") leaving LACPDUs on m0"; python3 "$LACPDUMP" "$RUNDIR/rm.pcap" "$PM0" | tail -3 | sed 's/^/    /'; }
expect_eventually "event: ${T}m0 was removed" 3 event "bond0.*${T}m0.*removed"
section "   and put back"
apply back "lacp active;"
whole "member back"

section "events"
kill $EVPID 2>/dev/null
sed 's/\x1b\[[0-9;]*m//g' "$RUNDIR/events.log" | tail -25 | sed 's/^/    /'
event "bond0.*${T}m1.*distributing.*link down" && pass "a member's link going down was an event" || fail "no event for the member link going down"
event "bond0.*down.*up" && pass "the bond coming up was an event" || fail "no event for the bond coming up"

section "counters"
[ "$(F m0 rxBad)$(F m1 rxBad)" = 00 ] && pass "no bad frames on either member" || fail "rxBad $(F m0 rxBad) $(F m1 rxBad)"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics counter nonzero"; else pass "panics counter is zero"; fi
rc "$SOCK" show bonds 2>&1 | sed 's/^/    /'
finish
