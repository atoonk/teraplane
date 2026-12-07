#!/usr/bin/env python3
"""Pivot a perf-suite CSV into a forwarded-Mpps table: rows = system/feature,
columns = queue counts. Cell = median forwarded over reps. Usage:
  summarize.py results/perf-*.csv
"""
import csv
import statistics
import sys


def load(path):
    rows = []
    with open(path) as f:
        for r in csv.DictReader(f):
            if r.get("system", "").startswith("#"):
                continue
            rows.append(r)
    return rows


def main(path):
    rows = load(path)
    if not rows:
        print("(no data)")
        return
    queues = sorted({int(r["queues"]) for r in rows})
    # key = (system, feature); teraplane keeps its feature, others collapse to the system
    agg = {}
    for r in rows:
        sysname = r["system"]
        label = sysname if sysname != "teraplane" else f"teraplane/{r['feature']}"
        key = (label, int(r["queues"]))
        agg.setdefault(key, []).append(float(r["forwarded_mpps"]))
    labels = sorted({k[0] for k in agg},
                    key=lambda s: (0 if s == "kernel" else 1 if s == "vpp" else 2, s))

    w = max(len(l) for l in labels) + 2
    hdr = f"{'system/feature':<{w}}" + "".join(f"{str(q)+'q':>10}" for q in queues)
    print("forwarded Mpps (median of reps)")
    print(hdr)
    print("-" * len(hdr))
    for lbl in labels:
        line = f"{lbl:<{w}}"
        for q in queues:
            vals = agg.get((lbl, q))
            line += f"{statistics.median(vals):>10.2f}" if vals else f"{'-':>10}"
        print(line)


if __name__ == "__main__":
    main(sys.argv[1])
