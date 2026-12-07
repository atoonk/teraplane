#!/usr/bin/env python3
"""Turn one sample_blob into one CSV row, or say the sample is invalid.

This exists because of a specific failure. Nearly every interesting counter in
api.NATState is tagged `omitempty`, so a zero value is OMITTED from the JSON
entirely: `d.get('sessActive', 0)` returns 0 when there are genuinely no
sessions AND when the document is missing, truncated, or simply the wrong one.
The two are indistinguishable per-field, by design, and the harness has already
been burned three times by instruments that reported plausible values while
measuring nothing.

The way out is not to check the counters -- it is to check the ANCHORS. Every
one of these documents has fields with no `omitempty` that are therefore always
present when the document is real. If the anchors are there, the document parsed
and is the right one, so an absent counter genuinely means zero. If the anchors
are missing, the sample is INVALID and is recorded as such rather than being
written out as a row of believable zeros.

Usage:
    sample-parse.py <elapsed> <fwd> <rx> <missed> <cpu> <stale_secs> < blob
Writes one CSV row to stdout; complaints to stderr.
"""
import json
import sys

# Anchors: no `omitempty` in api/api.go, so always present in a real document.
NAT_ANCHORS = ("enabled", "snat", "dnat", "passthrough")
LOG_ANCHORS = ("enabled", "capacity", "pending", "emitted", "dropped")
POOL_ANCHORS = ("address", "portsUsed", "portsFree", "util")

COLUMNS = [
    "elapsed_s", "fwd_mpps", "rx_mpps", "missed_mpps", "cpu_pct",
    "rss_mb", "heap_b", "heap_objs", "gc_count", "gc_pause_ns", "goroutines",
    "sess_active", "sess_created", "sess_expired", "mappings", "subscribers",
    "ports_used", "ports_cap", "blocks_used", "blocks_cap", "block_util",
    "pool_util", "refusals_total", "ref_pool_exhausted", "ref_grid_full",
    "ref_sub_sess", "ref_sub_port",
    "log_emitted", "log_dropped", "log_dropped_rec", "log_pending",
    "blocks_live", "coll_status", "coll_records", "coll_alloc", "coll_restate",
    "coll_free", "coll_live", "coll_conflicts", "coll_orphan", "coll_seqgaps",
    "coll_seqgap_recs", "coll_parse_err", "coll_rcvbuf_err", "coll_verified",
    "disk_free_gb", "field_timeouts", "sample_valid",
]


def split_sections(text):
    out, cur = {}, None
    for line in text.splitlines():
        if line.startswith("@@"):
            cur = line[2:].strip()
            out[cur] = []
        elif cur is not None:
            out[cur].append(line)
    return {k: "\n".join(v) for k, v in out.items()}


def load(sec, anchors, problems, name, core=True):
    """Parse one document and verify its anchors.

    Returns None when unusable. `core` says whether losing this document makes
    the whole sample worthless: the NAT state is core, the subscriber count and
    the logging state are not. A slow management call that timed out must not
    discard an otherwise good sample -- but it must not become a zero either, so
    its fields come out BLANK and the timeout is counted.
    """
    if sec and sec.strip().startswith(("TIMEOUT", "ERROR")):
        problems.append(f"{name}: {sec.strip().splitlines()[0]}")
        return "TIMEOUT" if not core else None
    if not sec or not sec.strip():
        problems.append(f"{name}: empty")
        return None
    try:
        d = json.loads(sec)
    except Exception as e:
        problems.append(f"{name}: unparseable ({type(e).__name__})")
        return None
    if not isinstance(d, dict):
        problems.append(f"{name}: not an object")
        return None
    missing = [a for a in anchors if a not in d]
    if missing:
        # This is the case that must never become zeros. An absent anchor means
        # the document is not what we think it is, so every omitempty counter
        # read from it would be a fiction.
        problems.append(f"{name}: missing anchors {missing}")
        return None
    return d


def awk_field(sec, prefix):
    # Blank, not zero, when the section was not collected. pprof is sampled every
    # third pass because a heap profile under load is expensive; a 0 in the rows
    # between would read as "the heap emptied", which is the silent-zero problem
    # this file exists to prevent.
    if not (sec or "").strip():
        return ""
    for line in (sec or "").splitlines():
        if line.startswith(prefix):
            parts = line.split()
            if len(parts) >= 3:
                try:
                    return int(float(parts[2]))
                except ValueError:
                    return 0
    return 0


def main():
    if len(sys.argv) < 7:
        sys.exit("usage: sample-parse.py <elapsed> <fwd> <rx> <missed> <cpu> <stale_secs>")
    elapsed, fwd, rx, missed, cpu = sys.argv[1:6]
    stale_secs = float(sys.argv[6])
    sec = split_sections(sys.stdin.read())
    problems = []

    nat = load(sec.get("NAT"), NAT_ANCHORS, problems, "show nat")
    log = load(sec.get("LOG"), LOG_ANCHORS, problems, "show nat logging", core=False)

    timeouts = sum(1 for d in (nat, log) if d == "TIMEOUT")
    # Only the core document decides validity. A timed-out side query leaves its
    # own fields blank and is counted, which is honest in both directions: the
    # sample is not discarded, and nothing it could not read is invented.
    valid = 1 if isinstance(nat, dict) else 0
    nat = nat if isinstance(nat, dict) else {}
    # The subscriber count now rides in the NAT document as an O(1) field, so
    # it is available on EVERY sample and shares the NAT document's validity.
    # It is not omitempty precisely so that absent can never read as zero.
    subs_to = not isinstance(nat, dict) or "subscribers" not in nat
    log_to = log == "TIMEOUT" or log is None

    log = log if isinstance(log, dict) else {}

    # --- pools: ports and the block grid --------------------------------
    pools = ((nat.get("sessions") or {}).get("pools") or [])
    ports_used = ports_cap = blocks_used = blocks_cap = 0
    block_util = pool_util = 0.0
    for p in pools:
        if not isinstance(p, dict):
            continue
        miss = [a for a in POOL_ANCHORS if a not in p]
        if miss:
            problems.append(f"pool entry missing anchors {miss}")
            valid = 0
            continue
        pu, pf = int(p["portsUsed"]), int(p["portsFree"])
        ports_used += pu
        ports_cap += pu + pf          # capacity is used+free; there is no cap field
        blocks_used += int(p.get("blocksUsed") or 0)
        blocks_cap += int(p.get("blocksCap") or 0)
        block_util = max(block_util, float(p.get("blockUtil") or 0.0))
        # Util is deliberately the LARGER of port and grid occupancy: the
        # binding resource, because either running out refuses the next
        # subscriber. Carried through so the pressure run can prove the report
        # names the real wall rather than a misleading port percentage.
        pool_util = max(pool_util, float(p["util"]))

    # --- impossible relationships ---------------------------------------
    if ports_used < 0 or ports_cap < 0:
        problems.append(f"negative ports: used={ports_used} cap={ports_cap}")
        valid = 0
    if ports_used > ports_cap:
        problems.append(f"ports_used {ports_used} > capacity {ports_cap}")
        valid = 0
    if blocks_cap and blocks_used > blocks_cap:
        problems.append(f"blocks_used {blocks_used} > cap {blocks_cap}")
        valid = 0
    sess_active = int(nat.get("sessActive") or 0)
    n_subs = "" if subs_to else int(nat.get("subscribers") or 0)
    if sess_active < 0 or (n_subs != "" and n_subs < 0):
        problems.append(f"negative counts: sessions={sess_active} subs={n_subs}")
        valid = 0
    pending = "" if log_to else int(log.get("pending") or 0)
    capacity = 0 if log_to else int(log.get("capacity") or 0)
    if capacity and pending != "" and pending > capacity:
        problems.append(f"log queue {pending} exceeds capacity {capacity}")
        valid = 0

    # --- refusals, from the table embedded in show nat -------------------
    fail = {f.get("reason"): int(f.get("count") or 0)
            for f in (nat.get("failures") or []) if isinstance(f, dict)}
    refus_total = sum(fail.values())

    # --- collector: CURRENT / STALE / UNAVAILABLE ------------------------
    # Never last-known-values. A dead collector left a plausible file behind for
    # 27 minutes of the hour and every counter in it was read as current.
    coll_status = "UNAVAILABLE"
    c = {}
    raw = sec.get("COLL", "")
    if raw.strip():
        try:
            c = json.loads(raw)
            snap = float(c.get("snapshotUnix") or 0)
            now = float((sec.get("NOW") or "0").strip() or 0)
            if snap <= 0:
                coll_status = "UNAVAILABLE"   # pre-heartbeat collector
            elif now - snap > stale_secs:
                coll_status = "STALE"
            else:
                coll_status = "CURRENT"
        except Exception:
            coll_status = "UNAVAILABLE"

    def cv(*path, default=""):
        if coll_status != "CURRENT":
            return ""            # blank, so nothing stale is ever plotted
        d = c
        for k in path:
            if not isinstance(d, dict) or k not in d:
                return default
            d = d[k]
        return d

    heap = sec.get("HEAP", "")
    gor = (sec.get("GOR") or "").split()
    row = [
        elapsed, fwd, rx, missed, cpu,
        int((sec.get("RSS") or "0").strip() or 0) // 1024,
        awk_field(heap, "# HeapAlloc"), awk_field(heap, "# HeapObjects"),
        awk_field(heap, "# NumGC"), awk_field(heap, "# PauseTotalNs"),
        # Blank, never 0. pprof is sampled every third pass, and a process that
        # is running cannot have zero goroutines -- a 0 here would read as a
        # collapse from 57 to nothing and back, forty-eight times a run. heap_b
        # was already handled this way; this was the one that got away.
        int(gor[3]) if len(gor) > 3 and gor[3].isdigit() else "",
        sess_active, int(nat.get("sessCreated") or 0), int(nat.get("sessExpired") or 0),
        int(nat.get("mappings") or 0), n_subs,
        ports_used, ports_cap, blocks_used, blocks_cap,
        round(block_util, 4), round(pool_util, 4),
        refus_total, fail.get("pool-exhausted", 0), fail.get("block-grid-full", 0),
        fail.get("subscriber-session-limit", 0), fail.get("subscriber-port-limit", 0),
        ("" if log_to else int(log.get("emitted") or 0)), ("" if log_to else int(log.get("dropped") or 0)),
        ("" if log_to else int(log.get("droppedRecords") or 0)), pending,
        ("" if log_to else int(log.get("blocksLive") or 0)),
        coll_status,
        cv("records"), cv("blocks", "alloc"), cv("blocks", "restate"),
        cv("blocks", "free"), cv("blocks", "liveNow"), cv("blocks", "conflicts"),
        cv("blocks", "orphanFree"), cv("ipfix", "seqGaps"),
        cv("ipfix", "seqGapRecords"), cv("validation", "parseErrors"),
        cv("kernel", "udpRcvbufErrorsDelta"), cv("blocks", "conflictsVerified"),
        int((sec.get("DISK") or "0").strip() or 0) // 1000000000,
        timeouts,
        valid,
    ]
    print(",".join(str(x) for x in row))
    for p in problems:
        print(f"sample-invalid: {p}", file=sys.stderr)


if __name__ == "__main__":
    main()
