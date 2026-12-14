#!/usr/bin/env bash
# 518 - one virtual router's trouble does not reach another's.
#
# Two routers on one LAN. r1 is the Active Router (priority 200) of VRID 1,
# version 3 at 1 s; r2 is its Backup. What r2 reads of VRRP from the wire is
# bounded, and the bound must be each virtual router's own:
#
#   1. r2 also runs 100 version 2 groups at 1 s. r1 runs the same VRIDs as
#      version 3 at 10 ms, the half-done step of a version migration: 2500
#      advertisements a poll for groups r2 cannot use. r2 must still hear r1
#      for VRID 1.
#   2. Both at 100 groups, version 3, 10 ms. r2 alone then drops groups 2 to
#      100, five times over: what those groups had used must not leave VRID
#      1 over a budget it never spent. A Backup at 10 ms takes over 35 ms
#      after the last advertisement it read.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e518
S1="$RUNDIR/$T-1.sock"; S2="$RUNDIR/$T-2.sock"

section "Topology"
vrswitch $T-sw lan0
vrport ${T}a0 $T-sw a0 lan0
vrport ${T}b0 $T-sw b0 lan0
# conf <file> <name> <port letter> <host part> <VRID 1 settings> <first> <last> <settings of the others>
conf() {
	{
		echo "system { hostname $2; }"
		echo "interfaces {"
		echo "    ${T}${3}0 {"
		echo "        driver afpacket;"
		echo "        address 10.61.0.$4/16;"
		echo "        vrrp 1 { address 10.61.1.1; $5 }"
		local v
		[ "$6" -gt 0 ] && for v in $(seq "$6" "$7"); do echo "        vrrp $v { address 10.61.1.$v; $8 }"; done
		echo "    }"
		echo "}"
		echo "routing { table main { } }"
	} >"$1"
}
conf "$RUNDIR/r1-mig.conf" r1 a 2 "priority 200;" 2 101 "priority 200; advertise-interval 0.01;"
conf "$RUNDIR/r2-v2.conf"  r2 b 3 ""              2 101 "version 2;"
conf "$RUNDIR/r1-fast.conf" r1 a 2 "priority 200; advertise-interval 0.01;" 2 100 "priority 200; advertise-interval 0.01;"
conf "$RUNDIR/r2-fast.conf" r2 b 3 "advertise-interval 0.01;" 2 100 "advertise-interval 0.01;"
conf "$RUNDIR/r2-one.conf"  r2 b 3 "advertise-interval 0.01;" 0 0 ""

# vr1 <socket> <field> : one value of VRID 1 (IPv4) on r's port
vr1() { vr_field "$1" "$2" 1 ipv4 "$3"; }
became() { vr1 "$S2" ${T}b0 counters.becameActive; }
state2() { vr1 "$S2" ${T}b0 state; }
dropped() { rc "$S2" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin).get("rxDropped", 0))'; }
# mismatched: advertisements r2's routers read and dropped as the other version
mismatched() { rc "$S2" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; print(sum((r.get("counters") or {}).get("versionMismatch", 0) for r in json.load(sys.stdin).get("routers") or []))'; }

section "1. a version migration on 100 other groups"
start_teraplane "$RUNDIR/r1-mig.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
expect_eventually "r1 is the Active Router of VRID 1" 15 eval '[ "$(vr1 "$S1" ${T}a0 state | tr A-Z a-z)" = active ]'
start_teraplane "$RUNDIR/r2-v2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
expect_eventually "r2 is Backup for VRID 1" 15 eval '[ "$(state2 | tr A-Z a-z)" = backup ]'
B0=$(became); R0=$(dropped); X0=$(mismatched)
capture $T-sw b0 "vrrp" "$RUNDIR/mig.pcap"; CAP=$_CAP_PID
sleep 20
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
B1=$(became); R1=$(dropped); X1=$(mismatched)
N=$(tcpdump -nr "$RUNDIR/mig.pcap" 2>/dev/null | wc -l); N1=$(tcpdump -nr "$RUNDIR/mig.pcap" 2>/dev/null | grep -c "vrid 1,")
[ "$N" -ge 100000 ] && [ "$N1" -ge 15 ] && pass "pcap on r2's port: $N advertisements in about 20 s, $N1 of them for VRID 1" || fail "pcap on r2's port: $N advertisements, $N1 for VRID 1"
info "r2: became Active +$((B1 - B0)), own advertisements dropped +$((R1 - R0)), read and dropped as the other version +$((X1 - X0))"
[ "$B1" = "$B0" ] && pass "twenty seconds: r2 never became Active for VRID 1" || fail "r2 became Active $((B1 - B0)) times for VRID 1 while r1 advertised it"
[ "$((X1 - X0))" -ge 100000 ] && pass "the version 3 advertisements reached the version 2 routers and were dropped there ($((X1 - X0)))" || fail "only $((X1 - X0)) of the mismatched advertisements were read"
[ "$(state2 | tr A-Z a-z)" = backup ] && pass "r2 is Backup for VRID 1" || fail "r2 is $(state2) for VRID 1"

section "2. r2 drops 99 groups at 10 ms, five times"
rc "$S1" config load "$RUNDIR/r1-fast.conf" >/dev/null 2>&1
expect_ok "commit on r1 (100 groups at 10 ms)" rc "$S1" commit
total=0
for round in 1 2 3 4 5; do
	rc "$S2" config load "$RUNDIR/r2-fast.conf" >/dev/null 2>&1
	rc "$S2" commit >/dev/null 2>&1 || fail "round $round: commit of 100 groups"
	all_backup() { rc "$S2" -json show vrrp 2>/dev/null | python3 -c 'import json, sys; rs = json.load(sys.stdin).get("routers") or []; sys.exit(0 if len(rs) == 100 and all(r.get("state", "").lower() == "backup" for r in rs) else 1)'; }
	wait_for 15 all_backup || fail "round $round: r2 not Backup in all 100"
	sleep 2
	b=$(became)
	rc "$S2" config load "$RUNDIR/r2-one.conf" >/dev/null 2>&1
	rc "$S2" commit >/dev/null 2>&1 || fail "round $round: commit of one group"
	sleep 3
	a=$(became); total=$((total + a - b))
	info "round $round: VRID 1 became Active +$((a - b)), now $(state2)"
done
[ "$total" = 0 ] && pass "five rounds: r2 never became Active for VRID 1 as the others went" || fail "r2 became Active $total times for VRID 1 in five rounds"
[ "$(state2 | tr A-Z a-z)" = backup ] && pass "r2 is Backup for VRID 1" || fail "r2 is $(state2) for VRID 1"

if rc "$S2" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
