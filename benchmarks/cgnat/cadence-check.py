#!/usr/bin/env python3
"""The cadence gate. ONE implementation, used by the soak and by its self-test.

Written as a separate file specifically so the self-test exercises the code the
soak actually runs. A test that checks a reimplementation of the rule proves the
reimplementation correct and tells you nothing about the harness -- which is the
same mistake as e2e 371 asserting on a JSON shape the CLI never emits.

Verdicts:
  PASS   the series has the resolution it claims
  WARN   noticeable jitter, still usable
  FAIL   median well past target, OR a blind spot long enough that the run has
         no observations across a window that matters
  NODATA nothing to judge -- never a silent pass

Usage: cadence-check.py <file of "elapsed interval" lines> <target_secs>
Exit code is 0 for PASS/WARN, 1 for FAIL/NODATA.
"""
import sys

# A single gap this many times the target means the observer went blind, not
# that it was jittery. The hour's read storm produced 590s against a 10s target
# -- 59x -- and the old check called it acceptable because the MEDIAN was fine.
# Median alone cannot see a hole.
BLIND_MULT = 6
WARN_MULT = 3
MEDIAN_MULT = 1.5


def verdict(intervals, target):
    if not intervals:
        return "NODATA", {}
    iv = sorted(intervals)
    n = len(iv)
    st = {
        "n": n,
        "p50": iv[n // 2],
        "p95": iv[min(n - 1, int(n * 0.95))],
        "max": iv[-1],
        "slip": max(0, iv[-1] - target),
        # Slots the observer should have filled and did not.
        "missed": sum(max(0, i // target - 1) for i in iv),
    }
    if st["p50"] > target * MEDIAN_MULT:
        return "FAIL", st
    if st["max"] > target * BLIND_MULT:
        return "FAIL", st
    if st["max"] > target * WARN_MULT:
        return "WARN", st
    return "PASS", st


def main():
    if len(sys.argv) < 3:
        sys.exit("usage: cadence-check.py <cadence file> <target secs>")
    target = int(sys.argv[2])
    rows = []
    try:
        with open(sys.argv[1]) as f:
            for line in f:
                p = line.split()
                if len(p) == 2:
                    try:
                        rows.append(int(p[1]))
                    except ValueError:
                        pass
    except OSError:
        print("CADENCE NODATA: no cadence file was written")
        return 1
    # Drop the first interval: it is measured from run start, not sample to
    # sample, and is not a cadence observation.
    v, st = verdict(rows[1:], target)
    if v == "NODATA":
        print("CADENCE NODATA: no intervals recorded — the sampler produced nothing")
        return 1
    print(f"cadence {v}: requested {target}s | p50 {st['p50']}s p95 {st['p95']}s "
          f"max {st['max']}s | max slip {st['slip']}s | {st['missed']} slots missed "
          f"| {st['n']} samples")
    if v == "FAIL":
        if st["p50"] > target * MEDIAN_MULT:
            print(f"  the median {st['p50']}s is more than {MEDIAN_MULT}x the requested "
                  f"{target}s: the series does not have the resolution it claims")
        if st["max"] > target * BLIND_MULT:
            print(f"  a {st['max']}s gap against a {target}s target is a blind spot, "
                  f"not jitter: nothing was observed across it")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
