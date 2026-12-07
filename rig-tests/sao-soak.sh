#!/usr/bin/env bash
# The soak: line rate through CGNAT + an ACL + flow tracking/export, sampled on
# the DUT every SAMPLE seconds, with failure conditions that are checked rather
# than eyeballed.
#
# Why this shape: a throughput arm proves capability for ten seconds. This is
# the only test in the campaign that can catch a leak, a session-table drift, a
# counter that only moves after ten minutes, or a store that stops agreeing with
# itself under sustained churn -- the class of bug a green ten-second run walks
# straight past.
#
# Shape B: VLAN 2043 is nat inside (the generator's traffic), VLAN 2044 is nat
# outside. The switch drops 2044, which costs nothing: the DUT's own TX counter
# is the measurement and the frames are counted before the switch sees them.
#
# Usage: DUT=... PEER=... SSH="sshpass -e ssh -o ..." BIN=... RC=... \
#        [MINUTES=15] [SAMPLE=10] [FLOWS=12288] [EV=/path] bash rig-tests/sao-soak.sh
#
# NEVER touches eno1: management on both boxes.
set -u
DUT=${DUT:?set DUT}; PEER=${PEER:?set PEER}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.qa}; RC=${RC:-/tmp/m6/teractl.qa}
MINUTES=${MINUTES:-15}; SAMPLE=${SAMPLE:-10}; FLOWS=${FLOWS:-12288}
VLAN=${VLAN:-2043}; OUTVLAN=${OUTVLAN:-2044}
EV=${EV:-/tmp/qa-soak}; SOCK=/tmp/sk.sock; CONF=/tmp/sk.conf; LOG=/tmp/sk.log
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
mkdir -p "$EV"
pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }

DMAC=$(dut "cat /sys/class/net/eno2/address" | tr -d '\r\n')
PIP=192.168.43.2
COLL=${COLL:-127.0.0.1}

sec "Config: CGNAT (/24 pool) + 50-term ACL + flow tracking and IPFIX export"
acl=$(python3 -c '
print("acl { filter soak {")
for i in range(50): print(f"    term t{i} {{ source 10.{i//254+1}.{i%254+1}.7/32; action deny; }}")
print("    default-action permit;\n} }")')
conf=$(cat <<CONF
system {
    hostname soakdut;
    flows { enable; max-flows 2000000;
        export { collector $COLL { port 4739; } active-timeout 60; queue-depth 262144; } }
}
interfaces {
    eno2 { driver mlx5; queues 16;
        vlan $VLAN    { address 192.168.43.1/24; nat inside; ingress-acl [ soak ]; }
        vlan $OUTVLAN { address 192.168.44.1/24; nat outside; }
    }
}
routing {
    table main { route 203.0.113.0/24 { next-hop 192.168.44.9; } }
    neighbor 192.168.44.9 02:00:00:00:00:02;
}
nat {
    max-sessions 4000000;
    pool public { prefix 198.51.100.0/24; }
    cgnat subs { from 10.0.0.0/8; pool public;
                 max-sessions-per-subscriber 200000; max-ports-per-subscriber 200000; }
    timeouts { udp 300; icmp 60; tcp-established 7440; }
}
$acl
CONF
)
case "$conf" in *eno1*) echo "REFUSED: names management"; exit 2;; esac
printf '%s\n' "$conf" > "$EV/config.conf"
printf '%s\n' "$conf" | dut "sudo tee $CONF >/dev/null"
dut "sudo pkill -f collector.py 2>/dev/null; sudo rm -f /tmp/soak-ipfix.jsonl; true" >/dev/null 2>&1
dut "cat > /tmp/collector.py" < "$(dirname "$0")/../synthetic-e2e-tests/405-flow-export/collector.py" >/dev/null 2>&1
dut "sudo sh -c 'setsid python3 /tmp/collector.py $COLL 4739 /tmp/soak-ipfix.jsonl > /tmp/coll.log 2>&1 < /dev/null &'" >/dev/null 2>&1
up=$(dut "sudo bash /tmp/m6/qa-start.sh $BIN $CONF $SOCK $LOG")
case "$up" in *UP*) ok "the daemon is up with CGNAT + ACL + flow export";;
    *) bad "daemon did not start: $up"; exit 1;; esac

sec "Soak: ${MINUTES} minutes at line rate, sampled every ${SAMPLE}s"
SECS=$((MINUTES * 60))
peer "sudo pkill -9 -x pio-blast 2>/dev/null; sleep 1
      sudo sh -c 'setsid /tmp/pio-blast -i eno2 -dst-mac $DMAC -vlan $VLAN -dst-ip 203.0.113.5 \
          -flows $FLOWS -queues 8 -size 64 -duration $((SECS + 60))s > /tmp/blast.log 2>&1 < /dev/null &'" >/dev/null 2>&1
sleep 20   # let the session table fill before the first sample

echo "t_s,forwarded_mpps,offered_mpps,missed_mpps,cpu_pct,rss_mb,sess_active,sess_created,out_of_ports,refusals,flow_records,flow_dropped,flow_active,panics" > "$EV/samples.csv"
T0=$(date +%s); t=0
while [ "$t" -lt "$SECS" ]; do
    if ! peer "pgrep -xc pio-blast" 2>/dev/null | grep -qE '^[1-9]'; then
        echo "  generator exited at t=${t}s -- ending the sampling loop"; break
    fi
    line=$(dut "bash /tmp/m6/win.sh 3 eno2" 2>/dev/null)
    natj=$(dut "sudo $RC -socket $SOCK show nat 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'")
    errs=$(dut "sudo $RC -socket $SOCK show nat errors 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk 'NR>1 {s+=\$2} END {print s+0}'")
    flows=$(dut "sudo $RC -socket $SOCK show flows 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -i '^export' | head -1")
    pan=$(dut "sudo $RC -socket $SOCK show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '/panic/{print \$NF}' | head -1")
    fwd=$(echo "$line" | grep -o 'forwarded=[0-9.]*' | cut -d= -f2)
    off=$(echo "$line" | grep -o 'offered=[0-9.]*' | cut -d= -f2)
    mis=$(echo "$line" | grep -o 'missed=[0-9.]*' | cut -d= -f2)
    cpu=$(echo "$line" | grep -o 'cpu=[0-9.]*' | cut -d= -f2)
    rss=$(echo "$line" | grep -o 'rss=[0-9]*' | cut -d= -f2)
    sa=$(echo "$natj" | awk '/^PAT:/{print $2}')
    sc=$(echo "$natj" | awk '/^PAT:/{print $5}')
    oop=$(echo "$natj" | grep -o '[0-9]* out-of-ports' | cut -d' ' -f1)
    rec=$(echo "$flows" | grep -o '[0-9]* records' | cut -d' ' -f1)
    drp=$(echo "$flows" | grep -o '[0-9]* dropped' | cut -d' ' -f1)
    fa=$(dut "sudo $RC -socket $SOCK show flows 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '/active/{print \$1; exit}'")
    echo "$t,${fwd:-},${off:-},${mis:-},${cpu:-},${rss:-},${sa:-},${sc:-},${oop:-0},${errs:-0},${rec:-0},${drp:-0},${fa:-0},${pan:-0}" >> "$EV/samples.csv"
    printf "  t=%4ds fwd=%s missed=%s rss=%sMB sess=%s flows=%s oop=%s refus=%s panics=%s\n" \
        "$t" "${fwd:-?}" "${mis:-?}" "${rss:-?}" "${sa:-?}" "${fa:-?}" "${oop:-0}" "${errs:-0}" "${pan:-0}"
    sleep $((SAMPLE > 4 ? SAMPLE - 4 : 1))
    t=$(( $(date +%s) - T0 ))
done
peer "sudo pkill -9 -x pio-blast 2>/dev/null; true" >/dev/null 2>&1

sec "Verdict"
python3 - "$EV/samples.csv" <<'PY' | tee "$EV/verdict.txt"
import csv, sys
rows = [r for r in csv.DictReader(open(sys.argv[1])) if r.get("forwarded_mpps")]
if len(rows) < 4:
    print("FAIL too few samples:", len(rows)); raise SystemExit
fwd = [float(r["forwarded_mpps"]) for r in rows]
rss = [float(r["rss_mb"]) for r in rows if r["rss_mb"]]
sess = [int(r["sess_active"]) for r in rows if r["sess_active"]]
oop = max(int(r["out_of_ports"] or 0) for r in rows)
refus = max(int(r["refusals"] or 0) for r in rows)
pan = max(int(r["panics"] or 0) for r in rows)
n = len(fwd); third = max(1, n // 3)
first, last = sum(fwd[:third]) / third, sum(fwd[-third:]) / third
drift = 100 * (last - first) / first if first else 0
rss_growth = 100 * (sum(rss[-third:]) / third - sum(rss[:third]) / third) / (sum(rss[:third]) / third) if rss else 0
print(f"samples={n} forwarded first-third={first:.2f} last-third={last:.2f} drift={drift:+.2f}%")
print(f"rss first-third={sum(rss[:third])/third:.0f}MB last-third={sum(rss[-third:])/third:.0f}MB growth={rss_growth:+.1f}%")
print(f"sessions min={min(sess) if sess else 0} max={max(sess) if sess else 0}")
print(f"out-of-ports={oop} nat-refusals={refus} panics={pan}")
verdict = []
if abs(drift) > 5: verdict.append(f"forwarded rate drifted {drift:+.2f}% (limit 5%)")
if rss_growth > 25: verdict.append(f"RSS grew {rss_growth:+.1f}% (limit 25%)")
if pan: verdict.append(f"panic counter is {pan}")
print("VERDICT " + ("PASS" if not verdict else "FAIL: " + "; ".join(verdict)))
PY
grep -q "VERDICT PASS" "$EV/verdict.txt" && ok "the soak held: no drift, no growth, no panics" || bad "soak verdict: $(grep VERDICT "$EV/verdict.txt")"
dut "sudo $RC -socket $SOCK show nat consistency" > "$EV/consistency.txt" 2>&1
grep -qiE "0 violations|agrees with itself|no violations" "$EV/consistency.txt" \
    && ok "the session store agrees with itself after the soak" \
    || bad "store inconsistent after the soak: $(head -2 "$EV/consistency.txt" | tr '\n' ' ')"
dut "sudo $RC -socket $SOCK show nat" > "$EV/nat-final.txt" 2>&1
dut "sudo $RC -socket $SOCK show flows" > "$EV/flows-final.txt" 2>&1
dut "sudo $RC -socket $SOCK show counters" > "$EV/counters-final.txt" 2>&1
recs=$(dut "wc -l < /tmp/soak-ipfix.jsonl 2>/dev/null" | tr -d '\r')
[ "${recs:-0}" -ge 1 ] && ok "the collector received $recs flow records during the soak" \
    || bad "the collector received nothing (export path or route)"

sec "teardown"
dut "sudo pkill -9 -x $(basename "$BIN") 2>/dev/null; sudo ip link del eno2.$VLAN 2>/dev/null; sudo ip link del eno2.$OUTVLAN 2>/dev/null; true" >/dev/null 2>&1
peer "sudo pkill -f collector.py 2>/dev/null; sudo pkill -9 -x pio-blast 2>/dev/null; true" >/dev/null 2>&1
echo -e "\n\033[1;36m== result ==\033[0m  \033[1;32m$pass\033[0m passed, \033[1;31m$fail\033[0m failed  (evidence in $EV)"
[ "$fail" -eq 0 ]
