#!/usr/bin/env bash
# 405 — application-aware IPFIX and NetFlow v9 flow export (docs/DESIGN-DPI.md
# §8, M6). Real traffic, real flows, real collector processes listening on
# real sockets, an IPFIX/v9 decoder written independently of Teraplane's
# encoders, and — when nfdump is installed — a collector nobody here wrote.
#
# What this scenario guards:
#   - records reach a collector, for IPv4 and IPv6, from ordinary traffic
#   - each record carries the APPLICATION NAME, not a classifier's number
#   - a flow produces exactly ONE record, at its end, never per packet
#   - an application-denied flow is exported as firewallEvent=3, so a collector
#     can tell "this happened" from "this was stopped"
#   - an operator clear reports flowEndReason=4 (forced), idle expiry reports 1
#   - a flow that outlives the active timeout is reported while it runs
#     (flowEndReason=2), and the interim and final records add up to the flow
#   - counters, packets and bytes survive the round trip
#   - a NetFlow v9 collector receives the same records as the IPFIX one, and
#     nfdump reads both alike (interfaces, next hop, counters)
#   - the exporter's own health is visible in show flows and /metrics
#
# Requires a binary built with a classifier: make build NDPI=static
#
#   lan 10.0.62.10 / 2001:db8:62::10 ─ e405a teraplane e405b ─ wan 10.0.63.10 / 2001:db8:63::10
#
# The collector runs in the ROOT namespace on 127.0.0.1, like the CGNAT logging
# scenarios (369, 371). That is not a convenience: the exporter sends from the
# daemon's ordinary kernel UDP socket, not through the dataplane, so a
# collector inside a test namespace is unreachable by construction — the first
# version of this scenario put it on the wan host and collected nothing.
# This scenario waits on two real idle timeouts and a classification, so it
# needs more than the default 150s budget.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-420}"
source "$(dirname "$0")/../lib/common.sh"
T=e405
SOCK="$RUNDIR/$T.sock"
RECS="$RUNDIR/$T-records.jsonl"
RECS9="$RUNDIR/$T-records-v9.jsonl"
IPFIX_PORT=$((14739 + RANDOM % 200))
V9_PORT=$((12055 + RANDOM % 200))

if ! grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null; then
    echo "SKIP: teraplane was built without a classifier (make build NDPI=static)"
    exit $E2E_SKIP
fi

section "Topology and collector"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.62.10/24 dev eth0
innns $T-a ip -6 addr add 2001:db8:62::10/64 dev eth0 nodad
innns $T-a ip route add default via 10.0.62.1
innns $T-a ip -6 route add default via 2001:db8:62::1
innns $T-b ip addr add 10.0.63.10/24 dev eth0
innns $T-b ip -6 addr add 2001:db8:63::10/64 dev eth0 nodad
innns $T-b ip route add default via 10.0.63.1
innns $T-b ip -6 route add default via 2001:db8:63::1

: >"$RECS"
python3 "$(dirname "$0")/collector.py" 127.0.0.1 $IPFIX_PORT "$RECS" \
    >"$RUNDIR/collector.log" 2>&1 </dev/null &
COLLECTOR_PID=$!
# Tracked by the harness, not by a private `trap ... EXIT`: a bare trap here
# REPLACES lib/common.sh's _cleanup, so teraplane and the namespaces leaked and the
# daemon sat on the e2e lock, wedging whichever lab ran next (369/418 hit the
# same thing).
_PIDS+=("$COLLECTOR_PID")
# A second collector speaking NetFlow v9: the same records through the other
# encoder, so the two can be compared field by field.
: >"$RECS9"
python3 "$(dirname "$0")/collector.py" 127.0.0.1 $V9_PORT "$RECS9" \
    >"$RUNDIR/collector-v9.log" 2>&1 </dev/null &
COLLECTOR9_PID=$!
_PIDS+=("$COLLECTOR9_PID")
sleep 0.5
if kill -0 $COLLECTOR_PID 2>/dev/null; then
    pass "the IPFIX collector is listening on 127.0.0.1:$IPFIX_PORT"
else
    fail "the collector did not start ($(tail -2 "$RUNDIR/collector.log"))"
fi
if kill -0 $COLLECTOR9_PID 2>/dev/null; then
    pass "the NetFlow v9 collector is listening on 127.0.0.1:$V9_PORT"
else
    fail "the v9 collector did not start ($(tail -2 "$RUNDIR/collector-v9.log"))"
fi

# nfdump, when installed, is the collector we did not write: it shares no
# assumption with our encoders or with collector.py, so it is the check that
# the templates, the v9 field types above 127 and the padding mean what we
# think. One nfcapd per format (they cannot share a port: our config refuses
# the same address:port twice). Absent, that arm says so and is skipped.
NF_COLLECTORS=""
if command -v nfcapd >/dev/null && command -v nfdump >/dev/null; then
    NF_PORT=$((13055 + RANDOM % 200)); NF9_PORT=$((NF_PORT + 1))
    mkdir -p "$RUNDIR/nf10" "$RUNDIR/nf9"
    nfcapd -p $NF_PORT -b 127.0.0.1 -w "$RUNDIR/nf10" -t 3600 >"$RUNDIR/nfcapd10.log" 2>&1 </dev/null &
    NFCAPD10_PID=$!
    nfcapd -p $NF9_PORT -b 127.0.0.1 -w "$RUNDIR/nf9" -t 3600 >"$RUNDIR/nfcapd9.log" 2>&1 </dev/null &
    NFCAPD9_PID=$!
    _PIDS+=("$NFCAPD10_PID" "$NFCAPD9_PID")
    sleep 0.5
    if kill -0 $NFCAPD10_PID 2>/dev/null && kill -0 $NFCAPD9_PID 2>/dev/null; then
        pass "nfcapd is listening for IPFIX on :$NF_PORT and NetFlow v9 on :$NF9_PORT"
        NF_COLLECTORS="collector 127.0.0.1 { port $NF_PORT; } collector 127.0.0.1 { port $NF9_PORT; format netflow-v9; }"
    else
        fail "nfcapd did not start ($(tail -2 "$RUNDIR/nfcapd10.log" "$RUNDIR/nfcapd9.log"))"
    fi
else
    echo "  (nfdump is not installed: the third-party collector arm is skipped)"
fi

cat >"$RUNDIR/protos.txt" <<'EOP'
host:"work.test"@WorkSite
host:"bad.test"@BadSite
EOP

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows {
        enable; udp 15; icmp 8;
        export {
            collector 127.0.0.1 { port $IPFIX_PORT; }
            collector 127.0.0.1 { port $V9_PORT; format netflow-v9; }
            $NF_COLLECTORS
            observation-domain 405; active-timeout 10;
        }
    }
    dpi { enable; packet-budget 8; classify-timeout 2; protocols-file $RUNDIR/protos.txt; }
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.62.1/24; address 2001:db8:62::1/64;
        ingress-acl lan-out;
    }
    ${T}b {
        driver afpacket;
        address 10.0.63.1/24; address 2001:db8:63::1/64;
    }
}
acl {
    filter lan-out {
        term block-bad { application badsite; count blocked; action deny; }
        term allow     { action permit; }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-b ping -c1 -W1 10.0.62.10 >/dev/null 2>&1
innns $T-b ping -c1 -W1 2001:db8:62::10 >/dev/null 2>&1
rc "$SOCK" clear flows -all >/dev/null 2>&1
sleep 0.5
# Drop the warm-up flows but keep the interface-name option records: they
# were sent with the first templates and come again only every
# template-interval, which is later than the assertions that need them.
grep -a '"template": 326' "$RECS" >"$RECS.keep" 2>/dev/null || true
cat "$RECS.keep" >"$RECS"

# recs <python expression over the record dict r> — count matching records.
# The expression travels in an environment variable, never spliced into the
# code: a filter ending in a quote character (every address literal does)
# otherwise collides with the quoting of the code that evals it, and the
# resulting SyntaxError counted as "0 matches" — which is how this scenario
# spent a round reporting that IPv6 export was broken while the records sat
# decoded and correct in the capture file.
recs() {
    RECS_EXPR="$1" python3 -c "
import json, os, sys
expr = os.environ['RECS_EXPR']
n = 0
for line in open('$RECS'):
    try:
        r = json.loads(line)
    except ValueError:
        continue
    try:
        if eval(expr, {}, {'r': r}):
            n += 1
    except Exception as e:
        print('recs filter error: %r' % (e,), file=sys.stderr)
        sys.exit(2)
print(n)
"
}
jget() { rc "$SOCK" -json "$@" 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('$JKEY',''))
except Exception: print('')
" 2>/dev/null; }

section "an IPv4 flow is exported when it ends"
http_server $T-b 10.0.63.10 8080
expect_http "IPv4 client reaches the server" $T-a "http://10.0.63.10:8080/"
rc "$SOCK" clear flows -all >/dev/null 2>&1
v4rec() { [ "$(recs "r.get('srcIP4')=='10.0.62.10' and r.get('dstPort')==8080")" -ge 1 ]; }
expect_eventually "the IPv4 flow reaches the collector" 15 v4rec

# The HTTP conversation, identified by its own source port: the harness also
# probes the server for readiness, and that probe is a real (one-SYN) flow
# which is exported too. Asserting on "the flow to port 8080" would be
# asserting on whichever record arrived first.
section "the record's contents survive the round trip"
python3 -c "
import json
rs=[json.loads(l) for l in open('$RECS') if l.strip()]
rs=[r for r in rs if r.get('dstPort')==8080 and r.get('packets',0)>=3]
assert rs, 'no multi-packet record for the HTTP conversation'
r=max(rs, key=lambda r: r['packets'])
assert r['template']==324, r
assert r['srcIP4']=='10.0.62.10' and r['dstIP4']=='10.0.63.10', r
assert r['proto']==6, r
assert r['octets']>=200, r
assert r['end']>=r['start'], r
open('$RUNDIR/httpport','w').write(str(r['srcPort']))
print('ok', r['packets'], 'packets', r['octets'], 'octets, app', repr(r.get('app')))
" && pass "the IPv4 record carries protocol, packets, octets and a sane time range" \
  || fail "the IPv4 record contents are wrong"

section "exactly one record per flow and direction, not one per packet"
HP=$(cat "$RUNDIR/httpport" 2>/dev/null || echo 0)
n=$(recs "r.get('srcPort')==$HP and r.get('dstPort')==8080")
if [ "$n" = "1" ]; then
    pass "the conversation produced exactly one forward record, not one per packet"
else
    fail "the conversation produced $n forward records (export is per-flow-end)"
fi

# A conversation is two unidirectional records — what every collector
# understands — with the reply's own counters, and the interfaces the other
# way round. The interface-name options records let the collector turn the
# ifIndex the data records carry back into a name.
section "the reply direction is its own record, interfaces named"
python3 -c "
import json
rs=[json.loads(l) for l in open('$RECS') if l.strip()]
names={r['inIf']: r['ifName'] for r in rs if r.get('template')==326}
assert names, 'no interface-name option records (template 326)'
fwd=[r for r in rs if r.get('srcPort')==$HP and r.get('dstPort')==8080][0]
rev=[r for r in rs if r.get('dstPort')==$HP and r.get('srcPort')==8080]
assert rev, 'no reverse record for the HTTP conversation'
rev=rev[0]
assert rev['srcIP4']=='10.0.63.10' and rev['dstIP4']=='10.0.62.10', rev
assert rev['packets']>=2 and rev['octets']>0, rev
assert fwd['tcpFlags']&0x02 and rev['tcpFlags']&0x12==0x12, (fwd['tcpFlags'], rev['tcpFlags'])
assert names.get(fwd['inIf'])=='${T}a', (fwd, names)
assert names.get(fwd['outIf'])=='${T}b', (fwd, names)
assert fwd['nextHop4']=='10.0.63.10', fwd
assert (rev['inIf'], rev['outIf'])==(fwd['outIf'], fwd['inIf']), (fwd, rev)
assert rev['nextHop4']=='10.0.62.10', rev
assert rev['app']==fwd['app'] and rev['endReason']==fwd['endReason'], (fwd, rev)
print('ok fwd', fwd['packets'], 'pkts', names[fwd['inIf']], '->', names[fwd['outIf']], 'rev', rev['packets'], 'pkts')
" && pass "forward and reverse records carry per-direction counters, flags, ingress/egress interface and next hop" \
  || fail "the reverse record or the interface names are wrong"

section "an operator clear reports flowEndReason=forced"
if [ "$(recs "r.get('srcPort')==$HP and r.get('endReason')==4")" = "1" ]; then
    pass "the cleared flow reports flowEndReason=4 (forced)"
else
    fail "flowEndReason was not 4 for a cleared flow"
fi

section "idle expiry reports flowEndReason=idle"
innns $T-a bash -c 'echo q | timeout 2 nc -u -w1 10.0.63.10 9999' >/dev/null 2>&1
idlerec() { [ "$(recs "r.get('proto')==17 and r.get('endReason')==1")" -ge 1 ]; }
expect_eventually "an idle-expired UDP flow reports flowEndReason=1" 40 idlerec

# A long flow is reported while it runs: every active-timeout, a record with
# flowEndReason=2 carrying the packets since the previous record, and a final
# record that starts where the last interim ended. The counters across all of
# them add up to the flow; nothing is reported twice or lost.
section "a long flow produces interim records on the active timeout"
rc "$SOCK" clear flows -all >/dev/null 2>&1
innns $T-a ping -q -i 0.2 -c 90 10.0.63.10 >"$RUNDIR/ping.log" 2>&1
sent=$(grep -oE '^[0-9]+ packets transmitted' "$RUNDIR/ping.log" | grep -oE '^[0-9]+')
interimrec() { [ "$(recs "r.get('proto')==1 and r.get('endReason')==2 and r.get('srcIP4')=='10.0.62.10'")" -ge 1 ]; }
expect_eventually "an interim record (flowEndReason=2) arrived while the flow ran" 10 interimrec
# The flow is fully accounted for once the records sum to what was sent.
# Whether the LAST record is a final (flowEndReason=1) or an interim depends
# on timing: a flow whose every packet was already in an interim record ends
# silently, like a Cisco cache entry — a zero-count final would only add a
# zero-length row at the collector.
accounted() { python3 -c "
import json,sys
rs=[json.loads(l) for l in open('$RECS') if l.strip()]
sys.exit(0 if sum(r['packets'] for r in rs if r.get('proto')==1 and r.get('srcIP4')=='10.0.62.10')>=$sent else 1)"; }
expect_eventually "every packet of the flow is in some record after the idle timeout" 30 accounted
python3 -c "
import json
rs=[json.loads(l) for l in open('$RECS') if l.strip()]
rs=[r for r in rs if r.get('proto')==1 and r.get('srcIP4')=='10.0.62.10']
rs.sort(key=lambda r: r['end'])
interim=[r for r in rs if r['endReason']==2]
final=[r for r in rs if r['endReason']==1]
assert len(final)<=1, final
assert len(interim)>=1, rs
assert final==[] or rs[-1]['endReason']==1, ('a final record before an interim one', rs)
total=sum(r['packets'] for r in rs)
assert total==$sent, ('sum of records', total, 'sent', $sent, rs)
for a,b in zip(rs, rs[1:]):
    assert b['start']==a['end'], ('a record does not start where the previous ended', a, b)
print('ok', len(interim), 'interim +', len(final), 'final =', total, 'packets')
" && pass "interim and final records are contiguous and add up to the $sent packets sent" \
  || fail "the interim records do not account for the flow"

section "IPv6 flows are exported through the v6 template"
http_server $T-b "2001:db8:63::10" 8080
expect_http "IPv6 client reaches the server" $T-a "http://[2001:db8:63::10]:8080/"
rc "$SOCK" clear flows -all >/dev/null 2>&1
v6rec() { [ "$(recs "r.get('template')==325 and r.get('srcIP6')=='2001:db8:62::10'")" -ge 1 ]; }
expect_eventually "the IPv6 flow reaches the collector on template 325" 15 v6rec
v6nh() { [ "$(recs "r.get('template')==325 and r.get('srcIP6')=='2001:db8:62::10' and r.get('nextHop6')=='2001:db8:63::10'")" -ge 1 ]; }
expect_eventually "the IPv6 record resolves its next hop" 5 v6nh

# ${T}b has no filter attached: a flow that starts there is exported all
# the same, because export tracks every forwarded flow, not the filtered ones.
section "a flow entering an interface with no ACL is exported"
innns $T-b bash -c 'echo q | timeout 2 nc -u -w1 10.0.62.10 9998' >/dev/null 2>&1
rc "$SOCK" clear flows -all >/dev/null 2>&1
brec() { [ "$(recs "r.get('dstPort')==9998 and r.get('srcIP4')=='10.0.63.10'")" -ge 1 ]; }
expect_eventually "the unfiltered interface's flow reaches the collector" 15 brec

section "records carry the application NAME"
http_server $T-b 10.0.63.10 8443
innns $T-a bash -c 'timeout 3 openssl s_client -connect 10.0.63.10:8443 -servername portal.work.test </dev/null' >/dev/null 2>&1
sleep 1
rc "$SOCK" clear flows -all >/dev/null 2>&1
apprec() { [ "$(recs "r.get('app')=='WorkSite'")" -ge 1 ]; }
expect_eventually "a classified flow exports applicationName=WorkSite" 15 apprec

section "an application-denied flow is exported as firewallEvent=denied"
# The connection has to OUTLIVE its own identification. A deny lands on the
# first packet after the classifier names the flow, and a short TLS probe
# against a non-TLS port is named on its last packet — the M4 leak semantics,
# not a policy failure. An earlier version of this section used such a probe
# and reported "export lost the denied flow" when the ACL had simply never had
# a packet to deny. So: a listener that holds the connection open, and a
# client that keeps talking through the moment of identification.
innns $T-b python3 -c "
import socket
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('10.0.63.10', 8081)); s.listen(8)
while True:
    c, _ = s.accept()
    try:
        while c.recv(4096):
            pass
    except OSError:
        pass
" >/dev/null 2>&1 &
_PIDS+=("$!")
port_open() { innns $T-a bash -c 'timeout 1 nc -z 10.0.63.10 8081'; }
expect_eventually "the long-lived listener is up" 10 port_open
innns $T-a python3 -c "
import socket, time
c = socket.create_connection(('10.0.63.10', 8081), timeout=3)
req = b'GET /x HTTP/1.1\r\nHost: evil.bad.test\r\nUser-Agent: e405\r\n\r\n'
for _ in range(30):
    try:
        c.sendall(req)
    except OSError:
        break
    time.sleep(0.1)
" >/dev/null 2>&1
blocked=$(acl_hits "$SOCK" block-bad)
if [ "${blocked:-0}" -gt 0 ] 2>/dev/null; then
    pass "the application deny fired once the flow was identified ($blocked packets)"
else
    fail "block-bad never matched, so there is no denied flow to export"
fi
rc "$SOCK" clear flows -all >/dev/null 2>&1
denyrec() { [ "$(recs "r.get('fwEvent')==3")" -ge 1 ]; }
expect_eventually "the denied flow exports firewallEvent=3" 15 denyrec
# The record must still describe the flow, not just flag it: a denied
# conversation an operator cannot attribute is not much of a record.
python3 -c "
import json
rs = [json.loads(l) for l in open('$RECS') if l.strip()]
rs = [r for r in rs if r.get('fwEvent') == 3]
assert rs, 'no denied record'
r = rs[0]
assert r['app'] == 'BadSite', r
assert r['packets'] >= 2 and r['octets'] > 0, r
print('ok denied record:', r['app'], r['packets'], 'packets')
" && pass "the denied record carries the application that got it denied" \
  || fail "the denied record does not describe the flow"
if [ "$(recs "r.get('fwEvent')==2")" -ge 1 ]; then
    pass "permitted flows stay distinguishable (firewallEvent=2)"
else
    fail "no permitted flow carried firewallEvent=2"
fi


# The v9 collector saw the same conversation: the record that reached it is
# the IPFIX record field for field, decoded through v9's own template and
# options-template grammar, with the application name and interface name
# read back out of fixed NUL-padded strings.
section "the NetFlow v9 collector receives the same records"
v9rec() { python3 -c "
import json,sys
rs=[json.loads(l) for l in open('$RECS9') if l.strip()]
sys.exit(0 if any(r.get('srcPort')==$HP and r.get('dstPort')==8080 for r in rs) else 1)"; }
expect_eventually "the HTTP conversation reaches the v9 collector" 15 v9rec
python3 -c "
import json
ipfix=[json.loads(l) for l in open('$RECS') if l.strip()]
v9=[json.loads(l) for l in open('$RECS9') if l.strip()]
assert all(r['version']==9 for r in v9), 'a non-v9 record at the v9 collector'
assert all(r['version']==10 for r in ipfix), 'a non-IPFIX record at the IPFIX collector'
pick=lambda rs: [r for r in rs if r.get('srcPort')==$HP and r.get('dstPort')==8080]
a, b = pick(ipfix), pick(v9)
assert len(a)==1 and len(b)==1, (a, b)
a, b = a[0], b[0]
for k in ('template','srcIP4','dstIP4','srcPort','dstPort','proto','inIf','outIf','nextHop4','vrf','packets','octets','tcpFlags','tos','srcAS','dstAS','endReason','fwEvent','app','start','end'):
    assert a.get(k)==b.get(k), (k, a.get(k), b.get(k))
rev=[r for r in v9 if r.get('dstPort')==$HP and r.get('srcPort')==8080]
assert rev and rev[0]['srcIP4']=='10.0.63.10', rev
names={r['inIf']: r['ifName'] for r in v9 if r.get('template')==326}
assert names.get(a['inIf'])=='${T}a', (a, names)
# The v9 sequence counts packets: the packets seen so far are 0..n-1, no gap.
seqs=sorted(set(r['seq'] for r in v9))
assert seqs==list(range(len(seqs))), seqs
print('ok: v9 record matches on', a['packets'], 'packets,', len(seqs), 'v9 packets, no gap')
" && pass "the v9 record equals the IPFIX record field for field, interfaces named, packets in sequence" \
  || fail "the v9 record differs from the IPFIX one"
v9v6() { [ "$(python3 -c "
import json
rs=[json.loads(l) for l in open('$RECS9') if l.strip()]
print(sum(1 for r in rs if r.get('template')==325 and r.get('srcIP6')=='2001:db8:62::10'))")" -ge 1 ]; }
expect_eventually "the IPv6 flow reaches the v9 collector on template 325" 5 v9v6

if [ -n "$NF_COLLECTORS" ]; then
    section "nfdump decodes both formats the same way"
    # nfcapd writes its file on SIGTERM; give it a moment to close.
    kill -TERM $NFCAPD10_PID $NFCAPD9_PID 2>/dev/null
    for _ in $(seq 20); do
        kill -0 $NFCAPD10_PID 2>/dev/null || kill -0 $NFCAPD9_PID 2>/dev/null || break
        sleep 0.25
    done
    nfdump -R "$RUNDIR/nf10" -o csv >"$RUNDIR/nf10.csv" 2>"$RUNDIR/nfdump10.err" || true
    nfdump -R "$RUNDIR/nf9" -o csv >"$RUNDIR/nf9.csv" 2>"$RUNDIR/nfdump9.err" || true
    python3 -c "
import csv, json
ours=[json.loads(l) for l in open('$RECS') if l.strip()]
mine=[r for r in ours if r.get('srcPort')==$HP and r.get('dstPort')==8080][0]
def load(path):
    rows=list(csv.DictReader(open(path)))
    assert rows, path + ' holds no flows'
    return rows
for name, path in (('ipfix', '$RUNDIR/nf10.csv'), ('netflow-v9', '$RUNDIR/nf9.csv')):
    rows=load(path)
    hit=[r for r in rows if r.get('sa')=='10.0.62.10' and r.get('da')=='10.0.63.10' and r.get('sp')=='$HP' and r.get('dp')=='8080']
    assert len(hit)==1, (name, len(hit), rows[:3])
    r=hit[0]
    assert int(r['ipkt'])==mine['packets'] and int(r['ibyt'])==mine['octets'], (name, r['ipkt'], r['ibyt'], mine)
    assert r['pr'] in ('TCP','6'), (name, r['pr'])
    assert int(r['in'])==mine['inIf'] and int(r['out'])==mine['outIf'], (name, r['in'], r['out'], mine)
    assert r['nh']==mine['nextHop4'], (name, r['nh'], mine['nextHop4'])
    v6=[r for r in rows if r.get('sa')=='2001:db8:62::10']
    assert v6, (name, 'no IPv6 flow')
    print('ok', name, 'nfdump:', r['ipkt'], 'packets', r['ibyt'], 'bytes in', r['in'], 'out', r['out'], 'nh', r['nh'])
" && pass "nfdump reads the HTTP flow's packets, octets, interfaces and next hop from IPFIX and from v9 alike" \
  || fail "nfdump disagrees with our collector (see $RUNDIR/nf*.csv, nfdump*.err)"
fi

section "the exporter's own health is visible"
expect_show "show flows reports the IPFIX collector" "$SOCK" "127.0.0.1:$IPFIX_PORT ipfix: [0-9]+ datagrams sent" -- show flows
expect_show "show flows reports the v9 collector" "$SOCK" "127.0.0.1:$V9_PORT netflow-v9: [0-9]+ datagrams sent" -- show flows
expect_show "show flows counts the interim records" "$SOCK" "export: [0-9]+ records \([1-9][0-9]* interim" -- show flows
if rc "$SOCK" test flows export 2>&1 | grep -q "Injected a synthetic flow record"; then
    pass "teractl test flows export queues a synthetic record"
else
    fail "teractl test flows export did not inject"
fi
testrec() { [ "$(recs "r.get('srcIP4')=='192.0.2.1' and r.get('dstIP4')=='198.51.100.1' and r.get('dstPort')==443")" -ge 1 ]; }
expect_eventually "the synthetic record reaches the collector" 5 testrec
if rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
e=json.load(sys.stdin).get('export',{})
sys.exit(0 if e.get('enabled') and e.get('records',0)>0 else 1)"; then
    pass "the REST view reports the exporter and its record count"
else
    fail "the REST view does not report the exporter"
fi
# Only the two collectors of ours are still listening: the nfcapd pair was
# stopped above to flush its files, and test flows export just sent them the
# templates and a record, so their refusals are expected and counted on their
# own lines. The assertion is on the live collectors.
sendfails=$(rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try:
    cs=json.load(sys.stdin).get('export',{}).get('collectors',[])
    print(sum(c.get('sendFails',0) for c in cs if c.get('address','').endswith((':$IPFIX_PORT', ':$V9_PORT'))))
except Exception: print(-1)")
if [ "$sendfails" = "0" ]; then
    pass "every datagram to a listening collector was accepted by the socket"
else
    fail "$sendfails datagrams to a listening collector failed to send"
fi
dropped=$(rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('export',{}).get('dropped',0))
except Exception: print(-1)")
if [ "$dropped" = "0" ]; then
    pass "no records were dropped (no attribution holes)"
else
    fail "the exporter dropped $dropped records"
fi

section "forwarding is unaffected"
expect_http "traffic still forwards with export running" $T-a "http://10.0.63.10:8080/"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then
    fail "panics nonzero"
else
    pass "panics counter is zero"
fi

# A collector that died mid-run would make every later assertion above read as
# "the router exported nothing", so prove the instrument outlived the test.
if kill -0 $COLLECTOR_PID 2>/dev/null && kill -0 $COLLECTOR9_PID 2>/dev/null; then
    pass "both collectors survived the whole scenario"
else
    fail "a collector died during the run ($(tail -3 "$RUNDIR/collector.log" "$RUNDIR/collector-v9.log" 2>/dev/null))"
fi
kill $COLLECTOR_PID $COLLECTOR9_PID 2>/dev/null
finish
