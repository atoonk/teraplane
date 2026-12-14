#!/usr/bin/env bash
# 502 - A router that stops tells its LACP partner.
#
# The partner keeps sending on a member until it is told otherwise or its
# timeout runs out. At the slow rate that timeout is 90 seconds, and on a NIC
# whose link stays up when the process goes (AF_XDP, AF_PACKET) nothing else
# tells it. So on the way out Teraplane sends one LACPDU per member that says
# "out of sync, not collecting, not distributing".
#
#   Teraplane bond0 +-- e502m0 ==== m0 --+ kernel bond0 (802.3ad, slow rate)
#   10.0.9.1        +-- e502m1 ==== m1 --+ 10.0.9.10
#   (added by commit)
#   Teraplane bond1 +-- e502n0 ==== n0 --+ kernel bond1 (802.3ad, slow rate)
#   10.0.10.1       +-- e502n1 ==== n1 --+ 10.0.10.10
#
# What it holds Teraplane to:
#   - stopped with SIGTERM, the last frame it sends on each member is that
#     LACPDU, exactly one, and the kernel stops sending on both members well
#     inside a second;
#   - the contrast that shows the lab can fail: killed with SIGKILL it says
#     nothing, and five seconds later the kernel still has both members in
#     the bundle, sending to a router that is not there;
#   - after either, a start brings the bundle back;
#   - a commit that adds a second bond restarts the ports, which is the old
#     runner stopping: bond0's partner is told then too, the new bond bundles
#     without a daemon restart, and bond0 comes back with the same MAC.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e502
SOCK="$RUNDIR/$T.sock"
kbond_need

section "Topology (the kernel bond at the slow rate: a 90 s timeout)"
nsadd $T-s
mlink ${T}m0 $T-s m0
mlink ${T}m1 $T-s m1
mlink ${T}n0 $T-s n0
mlink ${T}n1 $T-s n1
kbond $T-s bond0 10.0.9.10/24 "lacp_rate slow" m0 m1
kbond $T-s bond1 10.0.10.10/24 "lacp_rate slow" n0 n1
# conf <file> [more interfaces]
conf() {
	cat >"$1" <<CONF
system {
    hostname $T;
}
interfaces {
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; lacp active; lacp-rate slow; } address 10.0.9.1/24; }
${2:-}
}
routing {
    table main {
    }
}
CONF
}
conf "$RUNDIR/teraplane.conf"
conf "$RUNDIR/two.conf" "    ${T}n0 { driver afpacket; }
    ${T}n1 { driver afpacket; }
    bond1  { bond { member ${T}n0; member ${T}n1; lacp active; lacp-rate slow; } address 10.0.10.1/24; }"
F() { lacp_field "$SOCK" bond0 ${T}$1 "$2"; }
both_bundled() {
	local m
	for m in m0 m1; do
		lacp_is "$SOCK" bond0 ${T}$m state distributing && kbond_bundled $T-s bond0 $m || return 1
	done
}
# The kernel's own port state: 0x08 in sync, 0x10 collecting, 0x20 distributing.
kernel_sends() { local a; a=$(kbond_member $T-s bond0 "$1" actor-state); [ -n "$a" ] && [ $((a & 0x20)) -ne 0 ]; }
kernel_stopped() { ! kernel_sends m0 && ! kernel_sends m1; }
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
BMAC=$(lacp_field "$SOCK" bond0 - mac)

section "the bundle forms"
expect_eventually "both members in the bundle at both ends" 20 both_bundled
[ "$(lacp_field "$SOCK" bond0 - lacp.rate)" = slow ] && pass "Teraplane runs the slow rate" || fail "rate is [$(lacp_field "$SOCK" bond0 - lacp.rate)]"
[ "$(F m0 partner.flags)" = "A-GSCD--" ] && pass "the kernel asks for the long timeout too (A-GSCD--)" || fail "partner flags on m0: [$(F m0 partner.flags)]"
expect_ping "the kernel bond -> Teraplane's bond address" $T-s 10.0.9.1

section "stopped with SIGTERM: the partner is told"
for m in m0 m1; do
	capture $T-s $m "" "$RUNDIR/term.$m.pcap"; eval "C_$m=$_CAP_PID"
done
PID=$LASTPID
T0=$(date +%s%N)
kill -TERM "$PID" 2>/dev/null
expect_eventually "the kernel stops sending on both members" 2 kernel_stopped
info "$(( ($(date +%s%N) - T0) / 1000000 )) ms after the signal (without the LACPDU: up to 90 s)"
wait_for 10 bash -c "! kill -0 $PID 2>/dev/null" || fail "teraplane did not exit"
sleep 3
kernel_stopped && pass "and still does not, 3 s later" || fail "the kernel went back to sending on a member"
kill $C_m0 $C_m1 2>/dev/null; wait $C_m0 $C_m1 2>/dev/null
for m in m0 m1; do
	mac=$(cat /sys/class/net/${T}$m/address)
	ours=$(python3 "$LACPDUMP" "$RUNDIR/term.$m.pcap" "$mac")
	last=$(tail -1 <<<"$ours" | sed -n 's/.* actor=[^ ]*,\([^, ]*\) partner=.*/\1/p')
	bye=$(grep -c "actor=[^ ]*,A-G----- " <<<"$ours")
	[ "$last" = "A-G-----" ] && [ "$bye" -eq 1 ] &&
		pass "$m: Teraplane's last LACPDU says A-G----- (out of sync, not collecting, not distributing), sent once" ||
		{ fail "$m: last LACPDU flags [$last], $bye that say A-G-----"; sed 's/^/    /' <<<"$ours" | tail -4; }
	# Nothing of Teraplane's follows it on the wire.
	after=$(tcpdump -e -n -r "$RUNDIR/term.$m.pcap" "ether src $mac" 2>/dev/null | tail -1)
	grep -q 0x8809 <<<"$after" && pass "$m: that LACPDU is the last frame Teraplane sent" || { fail "$m: a frame followed the leaving LACPDU"; echo "    $after"; }
done

section "started again"
rm -f "$SOCK"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane restart"; finish; exit 1; }
[ "$(lacp_field "$SOCK" bond0 - mac)" = "$BMAC" ] && pass "the same bond MAC ($BMAC)" || fail "the bond MAC changed: $BMAC, then $(lacp_field "$SOCK" bond0 - mac)"
expect_eventually "the bundle is back at both ends" 20 both_bundled
expect_ping "the kernel bond -> Teraplane's bond address" $T-s 10.0.9.1

section "killed with SIGKILL: nothing is said, and the partner keeps sending"
PID=$LASTPID
kill -KILL "$PID" 2>/dev/null
wait_for 10 bash -c "! kill -0 $PID 2>/dev/null" || fail "teraplane did not die"
sleep 5
kernel_sends m0 && kernel_sends m1 &&
	pass "5 s after the kill the kernel still sends on both members (it will for up to 90 s)" ||
	fail "the kernel stopped sending without being told: this lab's first half proves nothing"

section "started after the kill"
rm -f "$SOCK"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start after the kill"; finish; exit 1; }
expect_eventually "the bundle is back at both ends" 20 both_bundled
expect_ping "the kernel bond -> Teraplane's bond address" $T-s 10.0.9.1

section "a second bond added by commit: the ports restart, and bond0's partner is told"
capture $T-s m0 "ether proto 0x8809" "$RUNDIR/commit.pcap"; PC=$_CAP_PID
rc "$SOCK" config load "$RUNDIR/two.conf" >"$RUNDIR/load.out" 2>&1
grep -q "port restart" "$RUNDIR/load.out" && pass "the plan says so: $(grep -m1 'port restart' "$RUNDIR/load.out" | sed 's/  */ /g')" || { fail "the plan names no port restart"; sed 's/^/    /' "$RUNDIR/load.out"; }
PID=$LASTPID
expect_ok "commit" rc "$SOCK" commit
bond1_bundled() {
	local m
	for m in n0 n1; do
		lacp_is "$SOCK" bond1 ${T}$m state distributing && kbond_bundled $T-s bond1 $m || return 1
	done
}
expect_eventually "the new bond bundles with its partner" 20 bond1_bundled
expect_eventually "bond0 is back at both ends" 20 both_bundled
kill -0 "$PID" 2>/dev/null && [ "$LASTPID" = "$PID" ] && pass "the daemon was not restarted (pid $PID)" || fail "the daemon exited"
[ "$(lacp_field "$SOCK" bond0 - mac)" = "$BMAC" ] && pass "bond0 kept its MAC" || fail "bond0's MAC changed: $BMAC, then $(lacp_field "$SOCK" bond0 - mac)"
expect_ping "the kernel's second bond -> bond1's address" $T-s 10.0.10.1
expect_ping "the kernel's first bond -> bond0's address" $T-s 10.0.9.1
kill $PC 2>/dev/null; wait $PC 2>/dev/null
# The restarted runner's first LACPDU has heard no partner (flag d). The one
# before it is the old runner's last: it must be the leaving one, not a
# periodic LACPDU that still says "distributing".
ours=$(python3 "$LACPDUMP" "$RUNDIR/commit.pcap" "$(cat /sys/class/net/${T}m0/address)" | sed -n 's/.* actor=[^ ]*,\([^, ]*\) partner=.*/\1/p')
before=$(awk '/d/ { print prev; exit } { prev = $0 }' <<<"$ours")
[ "$before" = "A-G-----" ] && pass "the old runner's last LACPDU on m0 says A-G-----" ||
	{ fail "the LACPDU before the restarted runner's first says [$before]"; tr '\n' ' ' <<<"$ours"; echo; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
kill -0 "$LASTPID" 2>/dev/null && pass "teraplane is still running" || fail "teraplane exited"
finish
