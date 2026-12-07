#!/usr/bin/env bash
# ab.sh - interleaved binary A/B, the ONLY way to attribute a low 20M reading
# to a binary. RIG_BIN_A (known-good) vs RIG_BIN_B (suspect): six FULL fresh
# fleet bring-ups alternated A,B / B,A / A,B, two 20M rungs each = 6 samples
# per arm, order-balanced. Each arm's install is hash-gated; a bring-up whose
# installed hash cannot be proven is discarded up front, not annotated later.
set -u
. "$(dirname "$0")/lib.sh"
: "${RIG_BIN_A:?path to the known-good teraplane binary}"
: "${RIG_BIN_B:?path to the suspect teraplane binary}"
REPO="$(cd "$HERE/../.." && pwd)"
TS=$(date -u +%Y%m%dT%H%M%SZ)
COMMIT=$(git -C "$REPO" rev-parse --short HEAD)
OUT="$HERE/results/tailscale-100g-ab-$TS.csv"
HA=$(sha256sum "$RIG_BIN_A" | cut -c1-16); HB=$(sha256sum "$RIG_BIN_B" | cut -c1-16)
echo "arm A (known-good) $HA   arm B (suspect) $HB"
scp_to "$RIG_ROUTER" "$RIG_BIN_A" /tmp/teraplane.armA
scp_to "$RIG_ROUTER" "$RIG_BIN_B" /tmp/teraplane.armB
export EXTRA_ENV="--setenv=TERAPLANE_WG_TX_FASTPATH=1"
echo "ts,commit,test,offered_mpps,delivered_mpps,loss_pct,oob,cpu_busy_pct,conservation_residual_pct" > "$OUT"

rung() { # rung <label>
	S_origin "sudo pkill -x teractl 2>/dev/null; sleep 2
	    sudo setsid /tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $RIG_QUEUES -vlan $RIG_VLAN -dst-mac $RIG_ROUTER_MAC -src-ip $RIG_ORIGIN_SINK_IP -dst-ip $RIG_INNER_DST -dst-scatter 32 -size 20 -pps 20000000 -flows 256 -duration 75s >/tmp/gm.log 2>&1 </dev/null &
	    sleep 18" >/dev/null
	W=25 bash "$HERE/capture.sh" >/dev/null 2>&1
	python3 "$HERE/analyze.py" --csv > "$WORK/an.out" 2>&1
	grep -E "router RX|client RX|CONSERVATION|CPU:|STALE" "$WORK/an.out"
	ROW=$(grep '^CSVROW,' "$WORK/an.out" | cut -d, -f2-)
	[ -n "$ROW" ] && echo "$TS,$COMMIT,$1,$ROW" >> "$OUT"
	S_origin "sudo pkill -x teractl 2>/dev/null; true" >/dev/null; sleep 4
}
arm() { # arm <A|B> <bringup-index>
	local want; [ "$1" = A ] && want=$HA || want=$HB
	echo ""; echo "###### bringup $2 arm $1"
	S_router "sudo systemctl stop teraplane-x 2>/dev/null; sleep 1
	   sudo cp /tmp/teraplane.arm$1 /tmp/teraplane.install && sudo mv -f /tmp/teraplane.install /tmp/teraplane"
	got=$(S_router "sha256sum /tmp/teraplane | cut -c1-16")
	if [ "$got" != "$want" ]; then echo "###### DISCARD bringup $2 arm $1: installed $got"; return; fi
	echo "installed $got"
	bash "$HERE/fleet-up.sh" 32 2>&1 | grep -E "DIRECT|FAILED|approved" | sed 's/^/   /'
	S_router "sudo ethtool -K $RIG_NIC ntuple on 2>/dev/null; for id in \$(sudo ethtool -n $RIG_NIC 2>/dev/null|grep -oE 'Filter: [0-9]+'|awk '{print \$2}'); do sudo ethtool -N $RIG_NIC delete \$id 2>/dev/null; done
	   sudo ethtool -N $RIG_NIC flow-type udp4 dst-port $RIG_WG_PORT action $RIG_STEER_QUEUE >/dev/null 2>&1; sudo ethtool -X $RIG_NIC equal $RIG_STEER_QUEUE 2>/dev/null"
	for i in $(seq 1 30); do
		d=$(S_client "grep -haoE '[0-9]+/[0-9]+ clients DIRECT' /tmp/r1.log 2>/dev/null | tail -1")
		[ -n "$d" ] && { echo "   gate: $d"; break; }
		sleep 5
	done
	rung "20m-ab-$1"
	rung "20m-ab-$1"
}

arm A 1; arm B 2
arm B 3; arm A 4
arm A 5; arm B 6

echo ""; echo "===== rows -> $OUT ====="; column -s, -t "$OUT"
python3 - "$OUT" <<'PYEOF'
import csv, statistics, sys
rows = list(csv.DictReader(open(sys.argv[1])))
for arm in ("A", "B"):
    v = sorted(float(r["delivered_mpps"]) for r in rows if r["test"] == "20m-ab-" + arm)
    if v:
        print("arm %s: mean %.2fM  median %.2fM  [%s]" % (arm, sum(v) / len(v), statistics.median(v), " ".join("%.2f" % x for x in v)))
a = [float(r["delivered_mpps"]) for r in rows if r["test"] == "20m-ab-A"]
b = [float(r["delivered_mpps"]) for r in rows if r["test"] == "20m-ab-B"]
if a and b:
    d = 100 * (sum(b) / len(b)) / (sum(a) / len(a)) - 100
    print("B vs A: %+.1f%%  (|delta| under ~5%% with overlapping spreads = NULL; the suspect build is fine)" % d)
PYEOF
