#!/usr/bin/env bash
# Hardware-free memif throughput rows for the perf-suite regression gate.
#
# Runs the in-memory memif throughput benchmark (BenchmarkMemifThroughput:
# batched multi-flow traffic through the real memif rings + forwarding graph)
# and emits perf-suite-format CSV rows (system=memif, queues=1) that compare.py
# gates on — with NO NIC, root, veth, or lab. Single-core throughput is the most
# sensitive per-packet-ns regression detector (no multi-core contention noise).
#
# Usage:  benchmarks/perf-suite/memif-bench.sh [out.csv]
#   REPS=8 BT=1s   # env overrides: reps (CSV rows) and per-rep bench time
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
REPS="${REPS:-8}"
BT="${BT:-1s}"
commit="$(git rev-parse --short HEAD 2>/dev/null || echo nogit)"
ts="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p benchmarks/perf-suite/results
OUT="${1:-benchmarks/perf-suite/results/memif-$ts-$commit.csv}"

echo "ts,commit,system,feature,queues,pktsize,rep,offered_mpps,router_missed_mpps,forwarded_mpps,delivered_mpps,sink_missed_mpps,loss_pct,busy_cores,mpps_per_busy_core,hot_cores" > "$OUT"
go test ./internal/memif -run x -bench '^BenchmarkMemifThroughput$' -benchtime "$BT" -count "$REPS" 2>/dev/null | \
  awk -v ts="$ts" -v commit="$commit" '
    /Mpps/ {
      for (i = 1; i <= NF; i++) if ($i == "Mpps") m = $(i-1);
      rep++;
      printf "%s,%s,memif,baseline,1,64,%d,%s,0,%s,%s,0,0,1,%s,0\n", ts, commit, rep, m, m, m, m;
    }' >> "$OUT"

n=$(($(wc -l < "$OUT") - 1))
echo "wrote $n memif rows -> $OUT"
awk -F, 'NR>1{printf "  rep %s: %s Mpps\n",$7,$10}' "$OUT"
