#!/usr/bin/env python3
"""Regression check: compare a new perf-suite CSV against a baseline CSV.
Flags any (system, feature, queues) whose median forwarded Mpps dropped by
more than the threshold. Exit non-zero if any regression is found, so it can
gate a PR/commit. Usage:
  compare.py <baseline.csv> <new.csv> [--threshold 0.05]
"""
import csv
import statistics
import sys


def load(path):
    agg = {}
    with open(path) as f:
        for r in csv.DictReader(f):
            key = (r["system"], r["feature"], int(r["queues"]))
            agg.setdefault(key, []).append(float(r["forwarded_mpps"]))
    return {k: statistics.median(v) for k, v in agg.items()}


def main(argv):
    thr = 0.05
    args = [a for a in argv if not a.startswith("--")]
    for a in argv:
        if a.startswith("--threshold"):
            thr = float(a.split("=", 1)[1]) if "=" in a else float(argv[argv.index(a) + 1])
    base_path, new_path = args[0], args[1]
    base, new = load(base_path), load(new_path)

    regressions, improvements = [], []
    for key in sorted(set(base) & set(new)):
        b, n = base[key], new[key]
        if b <= 0:
            continue
        delta = (n - b) / b
        if delta < -thr:
            regressions.append((key, b, n, delta))
        elif delta > thr:
            improvements.append((key, b, n, delta))

    label = lambda k: f"{k[0]}/{k[1]} {k[2]}q"
    print(f"comparing {new_path} vs baseline {base_path} (threshold {thr*100:.0f}%)")
    if improvements:
        print("\nimprovements:")
        for k, b, n, d in improvements:
            print(f"  +{d*100:5.1f}%  {label(k):<28} {b:.2f} -> {n:.2f} Mpps")
    if regressions:
        print("\nREGRESSIONS:")
        for k, b, n, d in regressions:
            print(f"  {d*100:6.1f}%  {label(k):<28} {b:.2f} -> {n:.2f} Mpps")
        print(f"\n{len(regressions)} regression(s) beyond {thr*100:.0f}%")
        return 1
    print("\nno regressions beyond threshold.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
