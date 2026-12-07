#!/usr/bin/env python3
"""Convert the resident sampler's output into CSV rows, skipping what we already have.

Reads the whole sampler file on stdin, splits it on the delimiter, and hands each
blob to sample-parse.py -- the same validator the ssh path used, unchanged. This
file deliberately contains no validation logic of its own: the anchor checks,
silent-zero defences and collector CURRENT/STALE/UNAVAILABLE rules live in one
place, because the one time this project kept two copies of a rule (the cadence
gate) the test ended up checking the copy.

Two things it DOES own, because only it can:

Forwarding and CPU rates are deltas between consecutive samples, computed over
the SAMPLER'S OWN recorded interval. The controller's retrieval timing measures
the network; only the sampler knows when it sampled.

Cadence lines are written from that same recorded interval for the same reason.

Usage: ingest-samples.py <already_ingested> <csv_out> <cadence_out> <stale_secs> <helper_dir>
Prints the new total sample count. Silence means failure.
"""
import os
import subprocess
import sys

DELIM = "@@@SAMPLE"


def section(blob, name):
    out, want = [], False
    for line in blob.splitlines():
        if line.startswith("@@"):
            want = line[2:].strip() == name
            continue
        if want:
            out.append(line)
    return "\n".join(out).strip()


truncated = [False]


def main():
    already = int(sys.argv[1])
    csv_out, cad_out, stale, helper = sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
    raw = sys.stdin.read()

    chunks = []
    for part in raw.split(DELIM):
        part = part.strip("\n")
        if not part:
            continue
        head, _, body = part.partition("\n")
        f = head.split()
        if f and f[0] == "TRUNCATED":
            # Reported, never skipped. The sampler hit its disk guard and
            # stopped; every sample after this point does not exist, and a
            # series that ends early has no gap for the cadence gate to find.
            print("ingest: SAMPLER TRUNCATED -- %s" % head.strip(), file=sys.stderr)
            truncated[0] = True
            continue
        if len(f) < 2:
            continue
        try:
            chunks.append((int(f[0]), float(f[1]), body))
        except ValueError:
            continue

    if len(chunks) <= already:
        print("%d%s" % (len(chunks), " TRUNCATED" if truncated[0] else ""))
        return 0

    prev = None
    if already > 0:
        prev = chunks[already - 1]

    for elapsed, interval, body in chunks[already:]:
        # Rates from counter deltas over the sampler's interval. A missing NIC
        # section yields blank rates, not zero: "no traffic" and "no reading"
        # must not look alike.
        fwd = rx = missed = cpu = ""
        nic = section(body, "NIC").split()
        cpun = section(body, "CPU").split()
        if prev is not None and interval > 0:
            pnic = section(prev[2], "NIC").split()
            pcpu = section(prev[2], "CPU").split()
            if len(nic) == 4 and len(pnic) == 4:
                d = [int(a) - int(b) for a, b in zip(nic, pnic)]
                rx = round(d[0] / interval / 1e6, 2)
                fwd = round(d[1] / interval / 1e6, 2)
                missed = round((d[2] + d[3]) / interval / 1e6, 2)
            if len(cpun) == 2 and len(pcpu) == 2:
                dt = int(cpun[0]) - int(pcpu[0])
                di = int(cpun[1]) - int(pcpu[1])
                if dt > 0:
                    cpu = round(100.0 * (dt - di) / dt, 1)
        try:
            r = subprocess.run(
                [sys.executable, os.path.join(helper, "sample-parse.py"),
                 str(elapsed), str(fwd), str(rx), str(missed), str(cpu), stale],
                input=body.encode(), capture_output=True, timeout=30)
        except Exception as e:
            print(f"ingest: sample-parse failed at T+{elapsed}s: {e}", file=sys.stderr)
            return 1
        if r.stderr:
            sys.stderr.write(r.stderr.decode("utf-8", "replace"))
        row = r.stdout.decode().strip()
        if not row:
            print(f"ingest: no row produced at T+{elapsed}s", file=sys.stderr)
            return 1
        with open(csv_out, "a") as f:
            f.write(row + "\n")
        with open(cad_out, "a") as f:
            f.write(f"{elapsed} {int(round(interval))}\n")
        prev = (elapsed, interval, body)

    print("%d%s" % (len(chunks), " TRUNCATED" if truncated[0] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
