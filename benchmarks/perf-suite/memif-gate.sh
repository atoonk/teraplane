#!/usr/bin/env bash
# Hardware-free memif regression gate: measure current memif throughput and
# compare it against the committed baseline with compare.py. Exits non-zero if
# forwarded Mpps regressed beyond the threshold — suitable for CI / a PR gate,
# no lab required.
#
# Usage:  benchmarks/perf-suite/memif-gate.sh [--threshold 0.08]
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
D=benchmarks/perf-suite
THR="${THR:-0.08}"
for a in "$@"; do case "$a" in --threshold=*) THR="${a#*=}";; esac; done

new="$(mktemp /tmp/memif-new-XXXX.csv)"
trap 'rm -f "$new"' EXIT
"$D/memif-bench.sh" "$new" >/dev/null
echo "current run:"; awk -F, 'NR>1{print "  rep "$7": "$10" Mpps"}' "$new"
"$D/compare.py" "$D/memif-baseline.csv" "$new" --threshold="$THR"
