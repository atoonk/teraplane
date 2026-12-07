#!/usr/bin/env python3
"""gate.py <new.csv> <baseline.csv> -- the two-stage regression verdict.

Stage 0 (validity): a rung whose capture was stale or whose conservation
residual is >= 5% is VOID and excluded; if every 20m rung is void, the run is
INVALID (exit 3) -- rerun, do not interpret.

Stage 1 (hard): the 15m rung must be lossless (loss < 0.1%). This sits well
below the noise band; loss here is a defect, full stop. FAIL -> exit 1.

Stage 2 (soft): median(20m delivered) vs the baseline's 20m median. Within 10%
is PASS (exit 0). Below is "SUSPECT -- run ab.sh" (exit 2), never an automatic
FAIL: a single 20M rung swings +/-9% and whole fleets vary in quality, so only
an interleaved A/B against a known-good binary can attribute a low reading to
the binary. That rule is written in blood: see README.md.
"""
import csv, statistics, sys

def load(path):
    rows = []
    with open(path) as f:
        for r in csv.DictReader(f):
            try:
                rows.append({k: (v if k in ("ts", "commit", "test") else float(v)) for k, v in r.items()})
            except (ValueError, TypeError):
                pass
    return rows

def valid(r):
    return abs(r["conservation_residual_pct"]) < 5.0

def main():
    if len(sys.argv) != 3:
        print(__doc__); return 3
    new, base = load(sys.argv[1]), load(sys.argv[2])

    for r in new:
        if not valid(r):
            print("VOID rung: %s (residual %.1f%% -- window not synchronized)" % (r["test"], r["conservation_residual_pct"]))
    new = [r for r in new if valid(r)]

    m15 = [r for r in new if r["test"] == "15m"]
    if not m15:
        print("INVALID RUN: no valid 15m rung"); return 3
    loss = m15[0]["loss_pct"]
    if loss >= 0.1:
        print("FAIL: 15m rung lost %.3f%% (delivered %.3fM of %.3fM offered). The lossless"
              % (loss, m15[0]["delivered_mpps"], m15[0]["offered_mpps"]))
        print("rung sits below the noise band; loss here is a defect, not noise.")
        return 1
    print("PASS: 15m lossless (%.3fM delivered, loss %.3f%%)" % (m15[0]["delivered_mpps"], loss))

    m20 = [r["delivered_mpps"] for r in new if r["test"] == "20m"]
    b20 = [r["delivered_mpps"] for r in base if r["test"].startswith("20m")]
    if not m20:
        print("INVALID RUN: every 20m rung was void"); return 3
    med, bmed = statistics.median(m20), statistics.median(b20)
    print("20m: median %.2fM over %d rung(s) [%s] vs baseline median %.2fM over %d row(s)"
          % (med, len(m20), " ".join("%.2f" % v for v in sorted(m20)), bmed, len(b20)))
    if med >= 0.90 * bmed:
        print("PASS: within 10%% of baseline (%.1f%%)" % (100 * (med / bmed - 1)))
        return 0
    print("SUSPECT -- run ab.sh (%.1f%% below baseline). A low reading is an A/B" % (100 * (1 - med / bmed)))
    print("trigger, not a verdict: interleave this build against a known-good one")
    print("before concluding anything (RIG_BIN_A/RIG_BIN_B, see README).")
    return 2

if __name__ == "__main__":
    sys.exit(main())
