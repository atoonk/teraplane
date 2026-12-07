#!/usr/bin/env python3
"""Resident sampler. Runs ON the DUT, samples locally, appends to a file.

The controller used to sample by ssh: one round trip (originally about twenty)
per sample, onto a box whose cores are saturated busy-polling at 36 Mpps, with a
multi-second measurement window held open inside the call. That could not hold a
10-second cadence -- p50 landed at 23s and grew to 49s as the session table
filled -- and no amount of collapsing round trips fixed it, because the cost was
the round trips existing at all.

So the sampler moves onto the DUT. It keeps its own monotonic schedule, never
talks to the network, and cannot be delayed by the controller's management read
storm because it does not share a process with it. The controller collects the
file whenever it likes; retrieval latency no longer perturbs cadence.

Output is the SAME @@-section blob the ssh path emitted, one blob per sample,
separated by a delimiter line. That is deliberate: sample-parse.py's anchor
validation, silent-zero defences and collector CURRENT/STALE/UNAVAILABLE logic
are reused unchanged rather than reimplemented, and a reimplementation is exactly
what would drift away from the thing it is supposed to check.

Usage: dut-sampler.py <interval_s> <out_path> <snapshot_path> <nic> [max_mb]
"""
import concurrent.futures as cf
import os
import subprocess
import sys
import time

DELIM = "@@@SAMPLE"
BUDGET = 6.0   # per-sample collection budget; set from the interval at startup
TERACTL = ["sudo", "/tmp/teractl", "-socket", "/tmp/cgnat.sock", "-json"]
PPROF = "http://127.0.0.1:6060/debug/pprof"


def run(args, timeout=None):
    # Bounded by BUDGET, which is a fraction of the sampling interval. Being
    # patient with a slow call is right; being patient past the next deadline is
    # not, because then one slow query costs a whole sample and the cadence this
    # sampler exists to protect is gone. The calls run concurrently, so the
    # budget bounds the WHOLE sample rather than each command in series.
    timeout = timeout or BUDGET
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout)
        return p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        # Distinguishable in the blob: a timed-out command is not an empty
        # document, and the two must not read the same downstream.
        return "TIMEOUT after %ss: %s\n" % (timeout, " ".join(args[-2:]))
    except Exception as e:
        return "ERROR %s: %s\n" % (type(e).__name__, " ".join(args[-2:]))


def curl(path, timeout=4):
    return run(["curl", "-s", "--max-time", str(timeout), f"{PPROF}/{path}"], timeout + 2)


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return ""


def teraplane_rss_kb():
    # /proc directly: no ps, no shell, nothing that can be slowed by load.
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm") as f:
                if f.read().strip() != "teraplane":
                    continue
            with open(f"/proc/{pid}/status") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        return line.split()[1]
        except Exception:
            continue
    return "0"


def disk_avail():
    try:
        st = os.statvfs("/")
        return str(st.f_bavail * st.f_frsize)
    except Exception:
        return "0"


def nic_counters():
    # ethtool locally. Keeping the forwarding measurement in the controller
    # meant a multi-second window held open inside an ssh call once per sample,
    # which was half the cadence budget. Rates are derived from deltas between
    # consecutive samples instead, over the sampler's OWN interval.
    out = run(["ethtool", "-S", NIC])
    want = ("rx_packets_phy:", "tx_packets_phy:", "rx_discards_phy:", "rx_out_of_buffer:")
    vals = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 2 and f[0] in want:
            vals[f[0].rstrip(":")] = f[1]
    return " ".join(vals.get(k.rstrip(":"), "0") for k in want)


def cpu_counters():
    # total and idle jiffies; the controller turns two samples into a percentage.
    for line in read("/proc/stat").splitlines():
        if line.startswith("cpu "):
            f = [int(x) for x in line.split()[1:]]
            return f"{sum(f)} {f[3] + f[4]}"
    return "0 0"


def heap_lines():
    return "\n".join(l for l in curl("heap?debug=1").splitlines()
                      if l.startswith(("# HeapAlloc", "# HeapObjects", "# NumGC", "# PauseTotalNs")))


def sample(pprof):
    # `show nat subscribers` is deliberately absent. It walked the slab,
    # materialised 160k subscriber records, sorted them and threw away all but
    # 100 -- to produce one integer, which `show nat` now carries in O(1). The
    # cheapest authoritative aggregate, not the most detailed command.
    #
    # CONCURRENTLY. In series, three management calls plus two pprof fetches can
    # exceed the interval on a loaded box, and the slowest one decides whether a
    # slot is missed. Run together, the sample costs about as long as its
    # slowest member, and that member is itself capped at BUDGET.
    jobs = {
        "NAT": lambda: run(TERACTL + ["show", "nat"]),
        "LOG": lambda: run(TERACTL + ["show", "nat", "logging"]),
        "HEAP": (heap_lines if pprof else (lambda: "")),
        "GOR": ((lambda: (curl("goroutine?debug=1").splitlines() or [""])[0])
                if pprof else (lambda: "")),
    }
    got = {}
    with cf.ThreadPoolExecutor(max_workers=len(jobs)) as ex:
        futs = {ex.submit(fn): k for k, fn in jobs.items()}
        for f in cf.as_completed(futs, timeout=BUDGET + 5):
            try:
                got[futs[f]] = f.result()
            except Exception:
                got[futs[f]] = "TIMEOUT collecting %s\n" % futs[f]
    for k in jobs:
        got.setdefault(k, "TIMEOUT collecting %s\n" % k)

    parts = [
        "@@NIC", nic_counters(),
        "@@CPU", cpu_counters(),
        "@@NAT", got["NAT"],
        "@@LOG", got["LOG"],
        "@@COLL", read(SNAP),
        "@@HEAP", got["HEAP"],
        "@@GOR", got["GOR"],
        "@@RSS", teraplane_rss_kb(),
        "@@DISK", disk_avail(),
        "@@NOW", str(int(time.time())),
    ]
    # Every marker starts its own line even when the value before it lacks a
    # trailing newline -- the failure that made a whole section vanish once.
    out = []
    for i in range(0, len(parts), 2):
        out.append(parts[i])
        v = parts[i + 1]
        if v:
            out.append(v if v.endswith("\n") else v + "\n")
    return "".join(x if x.endswith("\n") else x + "\n" for x in out)


def main():
    global SNAP, NIC
    if len(sys.argv) < 5:
        sys.exit("usage: dut-sampler.py <interval_s> <out> <snapshot> <nic> [max_mb]")
    interval = float(sys.argv[1])
    out_path = sys.argv[2]
    SNAP = sys.argv[3]
    NIC = sys.argv[4]
    max_bytes = int(sys.argv[5] if len(sys.argv) > 5 else 64) * 1024 * 1024
    global BUDGET
    # 60% of the interval: generous enough for a management call on a saturated
    # box, and still leaving the sample comfortably inside its own slot.
    BUDGET = max(3.0, interval * 0.6)

    with open(out_path, "w") as f:
        f.write("")
    start = time.monotonic()
    n = 0
    # A monotonic DEADLINE schedule, not sleep(interval). Sleeping for the
    # interval adds the work time to every gap and the series drifts late
    # forever; scheduling the next deadline absolutely means a slow sample steals
    # from its own slot and the one after it is back on time.
    deadline = start
    prev = start
    while True:
        deadline += interval
        now = time.monotonic()
        if now < deadline:
            time.sleep(deadline - now)
        else:
            # Missed the slot entirely: skip forward rather than burst-catch-up,
            # and let the gap show in the recorded interval.
            deadline = now
        n += 1
        t0 = time.monotonic()
        blob = sample(pprof=(n % 3 == 1))
        elapsed = int(t0 - start)
        iv = round(t0 - prev, 2)
        prev = t0
        try:
            if os.path.getsize(out_path) > max_bytes:
                # Bounded on disk. A sampler that fills the filesystem takes the
                # box down with it, which is a worse outcome than a short series.
                #
                # The cap must be sized for the run: at a /22 pool `show nat`
                # carries 1,024 pool entries and a blob is ~250 KB, so the old
                # fixed 64 MB stopped a 60-minute run at 44 minutes -- through
                # the clear, and through the drain. The caller computes it now;
                # this stays the guard of last resort.
                with open(out_path, "a") as f:
                    f.write(f"{DELIM} TRUNCATED after {n} samples at {max_bytes} bytes\n")
                return
            with open(out_path, "a") as f:
                f.write(f"{DELIM} {elapsed} {iv} {round(time.monotonic()-t0, 3)}\n")
                f.write(blob)
        except Exception:
            return


if __name__ == "__main__":
    main()
