#!/usr/bin/env bash
# 452 — flow export is operated live: collectors, the active timeout and the
# interface list change under `set` + `commit` without a port restart, and
# a collector that goes away is noticed, counted and forgiven.
#
# What this scenario guards:
#   - `system flows enable` with an export block and NO ACL exports every
#     forwarded flow (the "just works" promise)
#   - adding a second collector, changing the active timeout and narrowing the
#     interface list are live commits (the commit response says so, and the
#     port counters do not reset), and records keep flowing through them
#   - `interfaces [ lan ]` exports the flows that enter lan and none that
#     enter wan; deleting the list restores both
#   - a collector that stops listening is counted as send failures on THAT
#     collector, the other one is unaffected, an `export-collector` event is
#     published, and when it comes back the records resume and a recovery
#     event follows
#   - removing a collector stops its datagrams and leaves the other alone
#   - two collectors on one address are told apart by port on the set line
#
#   lan 10.0.64.10 ─ e452a teraplane e452b ─ wan 10.0.65.10
#
# The collectors run in the root namespace on 127.0.0.1 (see 405 for why).
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
T=e452
SOCK="$RUNDIR/$T.sock"
COLL="$(dirname "$0")/../405-flow-export/collector.py"
RECS1="$RUNDIR/$T-records-1.jsonl"
RECS2="$RUNDIR/$T-records-2.jsonl"
P1=$((14739 + RANDOM % 200))
P2=$((12055 + RANDOM % 200))

section "Topology and the first collector"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.64.10/24 dev eth0
innns $T-a ip route add default via 10.0.64.1
innns $T-b ip addr add 10.0.65.10/24 dev eth0
innns $T-b ip route add default via 10.0.65.1

# start_collector <port> <file>: the pid lands in CPID. Not `$(...)`: a
# subshell's _PIDS+= is lost, and a collector finish never kills holds the
# e2e lock for the next lab.
start_collector() {
    : >"$2"
    python3 "$COLL" 127.0.0.1 "$1" "$2" >"$2.log" 2>&1 </dev/null &
    CPID=$!
    _PIDS+=("$CPID")
    sleep 0.3
    kill -0 $CPID 2>/dev/null || { fail "collector on :$1 did not start ($(tail -2 "$2.log"))"; return 1; }
}
start_collector $P1 "$RECS1" && C1=$CPID && pass "the IPFIX collector is listening on 127.0.0.1:$P1"

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows {
        enable; udp 10; icmp 5;
        export {
            collector 127.0.0.1 { port $P1; }
            observation-domain 452; active-timeout 10;
        }
    }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.64.1/24; }
    ${T}b { driver afpacket; address 10.0.65.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.65.10 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.64.10 >/dev/null 2>&1

# recs <file> <python expression over r> — count matching records (405's
# rule: the expression travels in the environment, never spliced into code).
recs() {
    RECS_FILE="$1" RECS_EXPR="$2" python3 -c '
import json, os, sys
expr = os.environ["RECS_EXPR"]
n = 0
for line in open(os.environ["RECS_FILE"]):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    try:
        if eval(expr, {}, {"r": r}):
            n += 1
    except Exception as e:
        print("recs filter error: %r" % (e,), file=sys.stderr)
        sys.exit(2)
print(n)
'
}
# A UDP datagram to a fresh port is one flow with one packet, exported when
# it idles out (udp 10). <ns> <dst> <port>
udp_flow() { innns "$1" bash -c "echo q | timeout 1 nc -u -w1 $2 $3" >/dev/null 2>&1; }
export_json() { rc "$SOCK" -json show flows 2>/dev/null | python3 -c '
import json,sys
print(json.dumps(json.load(sys.stdin).get("export",{})))'; }
collector_field() { # <host:port> <field>
    export_json | ADDR="$1" FIELD="$2" python3 -c '
import json,os,sys
e=json.load(sys.stdin)
for c in e.get("collectors",[]):
    if c["address"]==os.environ["ADDR"]: print(c.get(os.environ["FIELD"],0)); break
else: print(-1)'
}
live_commit() { # <desc> -> the commit (of the candidate `set` built) must apply without a port restart
    local out
    out=$(api "$SOCK" -X POST http://localhost/v1/config/commit)
    if echo "$out" | grep -q '"portRestart":true'; then
        fail "$1: the commit restarted the ports: $out"
    elif echo "$out" | grep -q '"generation"'; then
        pass "$1: committed live (no port restart)"
    else
        fail "$1: commit failed: $out"
    fi
}
rxpkts() { rc "$SOCK" -json show interfaces 2>/dev/null | IF="${T}a" python3 -c '
import json,os,sys
for i in json.load(sys.stdin):
    if i.get("name")==os.environ["IF"]: print(i.get("rxPackets",0))'; }
# events: the stream's replay, as data lines. Two seconds of the stream then
# curl exits 28 (the stream never ends), so this is read into a variable and
# grepped there: under pipefail `events | grep -q` is 28 whatever grep found.
events() { local out; out=$(api "$SOCK" --max-time 2 -H 'Accept: text/event-stream' http://localhost/v1/events 2>/dev/null); grep '^data:' <<<"$out"; }
event_seen() { local out; out=$(events); grep -q "$1" <<<"$out"; }

section "with no ACL anywhere, a forwarded flow is exported"
udp_flow $T-a 10.0.65.10 9001
r1() { [ "$(recs "$RECS1" "r.get('dstPort')==9001 and r.get('srcIP4')=='10.0.64.10'")" -ge 1 ]; }
expect_eventually "the lan flow reaches the collector (no ingress-acl was needed)" 30 r1

section "a second collector on the same host is added live"
start_collector $P2 "$RECS2" && C2=$CPID && pass "the v9 collector is listening on 127.0.0.1:$P2"
RX0=$(rxpkts)
expect_ok "set collector 127.0.0.1 port $P2 format netflow-v9" rc "$SOCK" set system flows export collector 127.0.0.1 port $P2 format netflow-v9
live_commit "second collector"
udp_flow $T-a 10.0.65.10 9002
r2() { [ "$(recs "$RECS2" "r.get('dstPort')==9002 and r.get('version')==9")" -ge 1 ]; }
expect_eventually "the new v9 collector receives the next flow" 30 r2
r2a() { [ "$(recs "$RECS1" "r.get('dstPort')==9002 and r.get('version')==10")" -ge 1 ]; }
expect_eventually "the first collector still receives it too" 5 r2a
RX1=$(rxpkts)
[ "${RX1:-0}" -ge "${RX0:-1}" ] && [ "${RX0:-0}" -gt 0 ] \
    && pass "port counters survived the commit ($RX0 -> $RX1 rx on ${T}a)" \
    || fail "port counters reset across the commit ($RX0 -> $RX1)"
expect_show "show flows lists both collectors" "$SOCK" "127.0.0.1:$P2 netflow-v9" -- show flows
rc "$SOCK" show config 2>/dev/null | tr -d '\n' | tr -s ' ' | grep -q "collector 127.0.0.1 { port $P2; format netflow-v9; }" \
    && pass "show config prints the second collector" || fail "show config does not print the second collector"

section "the active timeout changes live"
expect_ok "set active-timeout 20" rc "$SOCK" set system flows export active-timeout 20
live_commit "active-timeout"
[ "$(export_json | python3 -c 'import json,sys; print(json.load(sys.stdin).get("activeTimeout"))')" = "20" ] \
    && pass "show flows reports active-timeout 20" || fail "show flows does not report the new active-timeout"
expect_fail "active-timeout below the floor is refused by set" rc "$SOCK" set system flows export active-timeout 5

section "interfaces [ lan ] exports what enters lan and nothing that enters wan"
expect_ok "set interfaces ${T}a" rc "$SOCK" set system flows export interfaces ${T}a
live_commit "interface list"
udp_flow $T-a 10.0.65.10 9003
udp_flow $T-b 10.0.64.10 9004
r3() { [ "$(recs "$RECS1" "r.get('dstPort')==9003")" -ge 1 ]; }
expect_eventually "the flow entering ${T}a is exported" 30 r3
if [ "$(recs "$RECS1" "r.get('dstPort')==9004")" = "0" ] && [ "$(recs "$RECS2" "r.get('dstPort')==9004")" = "0" ]; then
    pass "the flow entering ${T}b (not in the list) was not exported"
else
    fail "a flow entering an interface outside the list was exported"
fi
expect_ok "delete interfaces" rc "$SOCK" delete system flows export interfaces
live_commit "interface list removed"
udp_flow $T-b 10.0.64.10 9005
r5() { [ "$(recs "$RECS1" "r.get('dstPort')==9005 and r.get('srcIP4')=='10.0.65.10'")" -ge 1 ]; }
expect_eventually "with the list gone, a flow entering ${T}b is exported again" 30 r5

section "a collector that stops listening is counted, reported, and forgiven"
F0=$(collector_field 127.0.0.1:$P2 sendFails)
F1_0=$(collector_field 127.0.0.1:$P1 sendFails)
kill $C2 2>/dev/null; wait $C2 2>/dev/null
# Several flows: a connected UDP socket learns of the refusal on the write
# after the one that drew the ICMP, so one datagram may still count as sent.
for p in 9010 9011 9012; do udp_flow $T-a 10.0.65.10 $p; done
fails_grew() { [ "$(collector_field 127.0.0.1:$P2 sendFails)" -gt "${F0:-0}" ]; }
expect_eventually "send failures are counted on the dead collector" 40 fails_grew
[ "$(collector_field 127.0.0.1:$P1 sendFails)" = "${F1_0:-0}" ] \
    && pass "the live collector counts no failures" || fail "the live collector's sendFails moved"
expect_show "show flows names the failure" "$SOCK" "connection refused" -- show flows
failing_event() { event_seen "\"type\":\"export-collector\".*127.0.0.1:$P2.*\"failing\":true"; }
expect_eventually "an export-collector event says the collector is failing" 10 failing_event
# The state carries the same judgement as a field, so a page or a script
# need not replay events to know: sendFails is history, failing is now.
[ "$(collector_field 127.0.0.1:$P2 failing)" = "True" ] \
    && pass "show flows -json marks the collector failing" || fail "the collector state lacks failing=true"
r10() { [ "$(recs "$RECS1" "r.get('dstPort')==9012")" -ge 1 ]; }
expect_eventually "the live collector received the flows meanwhile" 10 r10

start_collector $P2 "$RECS2" && C2=$CPID && pass "the collector is back on :$P2"
# A refusal is reported on the write AFTER the datagram that drew it, and
# the kernel does not transmit the write that reports it: the sender
# re-dials and retries that datagram at once, so nothing emitted after the
# collector's return is lost to a stale error, and the first records to get
# through are preceded by templates or the fresh collector cannot decode
# them — both are asserted here.
for p in 9020 9021 9022; do udp_flow $T-a 10.0.65.10 $p; done
r20() { [ "$(recs "$RECS2" "r.get('dstPort') in (9020, 9021, 9022)")" -ge 1 ]; }
expect_eventually "records reach the returned collector, decodable at once" 40 r20
# Recovery is two datagrams in a row with no failure (one success proves
# nothing: a dead collector takes one datagram before the refusal shows). The
# three flows above expire on one wheel tick and can leave as ONE datagram, so
# the verdict then waits for the next export. A second wave, sent only after
# the first has arrived, is that next export; without it this step passed or
# failed on how the first wave happened to be batched.
for p in 9023 9024 9025; do udp_flow $T-a 10.0.65.10 $p; done
recovered_event() { event_seen "\"type\":\"export-collector\".*127.0.0.1:$P2.*\"failing\":false"; }
expect_eventually "an export-collector event says it recovered" 40 recovered_event
[ "$(collector_field 127.0.0.1:$P2 failing)" = "0" ] && [ "$(collector_field 127.0.0.1:$P2 sendFails)" -gt "${F0:-0}" ] \
    && pass "failing clears on recovery while sendFails keeps the history" || fail "failing/sendFails after recovery: $(collector_field 127.0.0.1:$P2 failing)/$(collector_field 127.0.0.1:$P2 sendFails)"
if [ "$(recs "$RECS2" "r.get('version')==9 and r.get('template')==324")" -ge 1 ]; then
    pass "the returned collector received its templates again (data decoded)"
else
    fail "the returned collector could not decode data (no template re-send)"
fi

section "removing a collector stops its datagrams and leaves the other alone"
M1=$(collector_field 127.0.0.1:$P1 messages)
expect_ok "delete collector 127.0.0.1 port $P2" rc "$SOCK" delete system flows export collector 127.0.0.1 port $P2
live_commit "collector removed"
expect_noshow "show flows no longer lists it" "$SOCK" "127.0.0.1:$P2" -- show flows
n2=$(wc -l <"$RECS2")
udp_flow $T-a 10.0.65.10 9030
r30() { [ "$(recs "$RECS1" "r.get('dstPort')==9030")" -ge 1 ]; }
expect_eventually "the remaining collector still receives flows" 30 r30
[ "$(wc -l <"$RECS2")" = "$n2" ] && pass "the removed collector received nothing more" \
    || fail "the removed collector still receives records"
[ "$(collector_field 127.0.0.1:$P1 messages)" -gt "${M1:-0}" ] \
    && pass "the remaining collector's datagram count moved on" || fail "the remaining collector's count did not move"
expect_fail "deleting a collector that is not configured is refused" rc "$SOCK" delete system flows export collector 203.0.113.9

section "health"
d=$(export_json | python3 -c 'import json,sys; print(json.load(sys.stdin).get("dropped",0))')
[ "$d" = "0" ] && pass "no records were dropped through the whole run" || fail "the exporter dropped $d records"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
kill -0 $C1 2>/dev/null && pass "the first collector survived the run" || fail "the first collector died"
finish
