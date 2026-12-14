#!/usr/bin/env bash
# 515 - many virtual routers at short intervals: a Backup hears them all.
#
# Two routers on one LAN, r1 the Active Router (priority 200) of every group.
# What a router accepts from the wire for VRRP is bounded per interface, and
# the bound has to cover what its own groups can hear.
#
#   1. 32 groups at the default 1 s. r1 alone is changed to 10 ms, as the
#      first step of changing a pair. r2 still has 1 s configured but times
#      r1 by the interval r1 advertises (version 3), so it must now hear 3200
#      advertisements a second. Not one group may change hands.
#   2. Both routers at 200 groups, 10 ms: 20000 advertisements a second,
#      more in one poll than the queue between the workers and the monitor
#      holds at once. Again no group may change hands.
#   3. r2 keeps one group, VRID 1 at 1 s. r1 stays its Active Router and
#      goes on advertising 199 other groups at 10 ms that r2 does not have:
#      someone else's groups on the same LAN. However many those are, r2
#      must hear r1 for its own.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e515
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"

section "Topology"
vrswitch $T-sw lan0
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}b0 $T-sw b0 lan0
conf() { # <file> <name> <port letter> <host part> <groups> <group settings>
	{
		echo "system { hostname $2; }"
		echo "interfaces {"
		echo "    ${T}${3}0 {"
		echo "        driver afpacket;"
		echo "        address 10.60.0.$4/16;"
		local v
		for v in $(seq 1 "$5"); do echo "        vrrp $v { address 10.60.1.$v; $6 }"; done
		echo "    }"
		echo "}"
		echo "routing { table main { } }"
	} >"$1"
}
conf "$RUNDIR/r1.conf" r1 a 2 32 "priority 200;"
conf "$RUNDIR/r2.conf" r2 b 3 32 ""
conf "$RUNDIR/r1-fast.conf" r1 a 2 32 "priority 200; advertise-interval 0.01;"
conf "$RUNDIR/r1-200.conf" r1 a 2 200 "priority 200; advertise-interval 0.01;"
conf "$RUNDIR/r2-200.conf" r2 b 3 200 "advertise-interval 0.01;"

# tally <socket> : "<routers> <active> <backup> <times any became Active> <advertisements refused>"
tally() {
	rc "$1" -json show vrrp 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
rs = d.get("routers") or []
st = [r.get("state", "").lower() for r in rs]
print(len(rs), st.count("active"), st.count("backup"),
      sum((r.get("counters") or {}).get("becameActive", 0) for r in rs), d.get("rxDropped", 0))'
}
is_tally() { [ "$(tally "$1" | cut -d" " -f1-3)" = "$2" ]; }

start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }

section "32 groups at 1 s: r1 Active, r2 Backup"
expect_eventually "r1 is the Active Router of all 32" 15 is_tally "$S1" "32 32 0"
expect_eventually "r2 is Backup in all 32" 15 is_tally "$S2" "32 0 32"
B0=$(tally "$S2" | cut -d" " -f4)
[ "$B0" = 0 ] && pass "r2 has never been Active" || fail "r2 became Active $B0 times before anything changed"

section "1. r1 alone goes to 10 ms"
capture $T-sw b0 "vrrp" "$RUNDIR/tob.pcap"; CAP=$_CAP_PID
rc "$S1" config load "$RUNDIR/r1-fast.conf" >/dev/null 2>&1
expect_ok "commit on r1" rc "$S1" commit
sleep 10
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
N=$(tcpdump -nr "$RUNDIR/tob.pcap" 2>/dev/null | wc -l)
[ "$N" -ge 20000 ] && pass "pcap on r2's port: $N advertisements in about 10 s (32 groups at 10 ms)" || fail "pcap on r2's port: only $N advertisements in about 10 s, want over 20000"
info "r2: $(tally "$S2") (routers, active, backup, became Active, refused)"
[ "$(tally "$S2" | cut -d" " -f4)" = 0 ] && pass "no group changed hands: r2 never became Active" || fail "r2 became Active $(tally "$S2" | cut -d" " -f4) times"
[ "$(tally "$S2" | cut -d" " -f5)" = 0 ] && pass "r2 refused no advertisement" || fail "r2 refused $(tally "$S2" | cut -d" " -f5) advertisements"
is_tally "$S1" "32 32 0" && is_tally "$S2" "32 0 32" && pass "r1 Active and r2 Backup in all 32" || fail "r1 $(tally "$S1"), r2 $(tally "$S2")"
[ "$(vr_field "$S2" ${T}b0 7 ipv4 active.advertiseInterval)" = 0.01 ] && [ "$(vr_field "$S2" ${T}b0 7 ipv4 advertiseInterval)" = 1 ] &&
	pass "r2 has 1 s configured and times r1 by the 10 ms it advertises" || fail "r2 group 7: its own $(vr_field "$S2" ${T}b0 7 ipv4 advertiseInterval), the Active Router's $(vr_field "$S2" ${T}b0 7 ipv4 active.advertiseInterval)"

section "2. 200 groups at 10 ms on both"
rc "$S1" config load "$RUNDIR/r1-200.conf" >/dev/null 2>&1
expect_ok "commit on r1" rc "$S1" commit
expect_eventually "r1 is the Active Router of all 200" 20 is_tally "$S1" "200 200 0"
rc "$S2" config load "$RUNDIR/r2-200.conf" >/dev/null 2>&1
expect_ok "commit on r2" rc "$S2" commit
expect_eventually "r2 is Backup in all 200" 20 is_tally "$S2" "200 0 200"
B1=$(tally "$S2" | cut -d" " -f4); D1=$(tally "$S2" | cut -d" " -f5)
sleep 10
B2=$(tally "$S2" | cut -d" " -f4); D2=$(tally "$S2" | cut -d" " -f5)
info "r2 after 10 s: $(tally "$S2")"
[ "$B2" = 0 ] && pass "ten seconds at 20000 advertisements a second: no group changed hands" || fail "r2 became Active $B2 times ($B1 of them as its groups started)"
[ "$D2" = "$D1" ] && pass "r2 refused no advertisement" || fail "r2 refused $((D2 - D1)) advertisements in ten seconds"
is_tally "$S1" "200 200 0" && is_tally "$S2" "200 0 200" && pass "r1 Active and r2 Backup in all 200" || fail "r1 $(tally "$S1"), r2 $(tally "$S2")"

section "3. r2 keeps VRID 1 alone; the LAN carries 199 other groups at 10 ms"
conf "$RUNDIR/r2-one.conf" r2 b 3 1 ""
{
	echo "system { hostname r1; }"
	echo "interfaces {"
	echo "    ${T}a0 {"
	echo "        driver afpacket;"
	echo "        address 10.60.0.2/16;"
	echo "        vrrp 1 { address 10.60.1.1; priority 200; }"
	for v in $(seq 2 200); do echo "        vrrp $v { address 10.60.1.$v; priority 200; advertise-interval 0.01; }"; done
	echo "    }"
	echo "}"
	echo "routing { table main { } }"
} >"$RUNDIR/r1-mixed.conf"
rc "$S1" config load "$RUNDIR/r1-mixed.conf" >/dev/null 2>&1
expect_ok "commit on r1 (VRID 1 at 1 s, 2 to 200 at 10 ms)" rc "$S1" commit
rc "$S2" config load "$RUNDIR/r2-one.conf" >/dev/null 2>&1
expect_ok "commit on r2 (VRID 1 only)" rc "$S2" commit
expect_eventually "r2 has the one group, Backup" 10 is_tally "$S2" "1 0 1"
other() { rc "$S2" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin).get("rxOtherDropped", 0))'; }
B3=$(tally "$S2" | cut -d" " -f4); D3=$(tally "$S2" | cut -d" " -f5); O3=$(other)
capture $T-sw b0 "vrrp" "$RUNDIR/mixed.pcap"; CAP=$_CAP_PID
sleep 20
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
B4=$(tally "$S2" | cut -d" " -f4); D4=$(tally "$S2" | cut -d" " -f5); O4=$(other)
info "r2 after 20 s: $(tally "$S2"); other groups' advertisements not read: $((O4 - O3))"
N1=$(tcpdump -nr "$RUNDIR/mixed.pcap" 2>/dev/null | grep -c "vrid 1,"); NA=$(tcpdump -nr "$RUNDIR/mixed.pcap" 2>/dev/null | wc -l)
[ "$NA" -ge 100000 ] && [ "$N1" -ge 15 ] && pass "pcap on r2's port: $NA advertisements in about 20 s, $N1 of them for VRID 1" || fail "pcap on r2's port: $NA advertisements, $N1 for VRID 1"
[ "$B4" = "$B3" ] && pass "twenty seconds: r2 never became Active for VRID 1" || fail "r2 became Active $((B4 - B3)) times while r1 kept advertising VRID 1"
[ "$D4" = "$D3" ] && pass "r2 lost none of VRID 1's advertisements" || fail "r2 dropped $((D4 - D3)) of its own advertisements"
[ "$((O4 - O3))" -gt 0 ] && pass "the other groups' flood was more than r2 reads: $((O4 - O3)) not read, its own unaffected" || info "r2 read every one of the other groups' advertisements"
is_tally "$S2" "1 0 1" && pass "r2 is Backup for VRID 1" || fail "r2: $(tally "$S2")"

if rc "$S2" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
