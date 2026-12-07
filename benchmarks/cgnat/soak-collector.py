#!/usr/bin/env python3
"""Attribution collector for the one-hour CGNAT soak.

The e2e collector (synthetic-e2e-tests/369-cgnat-logging/collector.py) writes one
appended line per record, line-buffered, with no receive-buffer tuning and no
sequence tracking, and it exits after 60 idle seconds. At 100k records/s that is
roughly 16 GB/hour into /tmp, and /tmp is the root filesystem on this rig. It is
the right tool for a 20-second scenario with 24 assertions and completely wrong
for an hour under churn.

This one is shaped the other way round:

    recv -> parse -> validate -> counters -> bounded ring -> discard

Disk cost is O(1) in the number of records. The snapshot file is rewritten in
place by truncate-and-write, so it stays a few kilobytes whether the run produced
a thousand records or a billion. Nothing is appended, ever.

What it adds over merely counting datagrams:

  * IPFIX SEQUENCE TRACKING per observation domain. The sequence counts data
    records sent BEFORE each message (RFC 7011 3.1), so the next message's
    sequence must equal the running total. A mismatch is a gap. Without this
    there is no way to tell "the dataplane under-emitted" from "the collector
    fell behind and the kernel dropped datagrams" — and the natural, wrong
    conclusion from a low record count is the former.

  * PER-BLOCK HOLD TIMES. Every allocation is remembered by (subscriber, lo, hi)
    and matched against its release, giving a distribution of how long blocks are
    actually held. That is the wire-side half of the reclaim-latency measurement:
    the claim under test is that something configured as 120 seconds does not
    quietly become half an hour at carrier scale.

  * ORPHANS AND DOUBLES. A release with no matching allocation, or a second
    allocation of a range already live, is an attribution bug rather than a
    volume problem, and is counted separately from everything else.

Usage: soak-collector.py <syslog_port> <ipfix_port> <snapshot_path> [ring_size]
Send SIGTERM for a final snapshot; it does not exit on idle.
"""

import collections
import json
import os
import re
import select
import signal
import socket
import struct
import sys
import time

DRAIN_BURST = 4096   # datagrams per ready socket per pass
SNAPSHOT_EVERY = 5.0  # seconds between snapshot rewrites
RCVBUF = 64 << 20     # asked for; the KERNEL decides, see grant checking below.
# setsockopt(SO_RCVBUF) is silently clamped to net.core.rmem_max. The default is
# 212992 bytes, which at ~150 bytes per syslog datagram is about 1400 datagrams
# of headroom -- under half a second at soak rates. The first version of this
# file asked for 8 MiB, got 208 KiB, said nothing, and lost 48% of the syslog
# stream to kernel receive overrun while reporting a clean parse. The harness now
# raises rmem_max before starting us, and we record what we were actually granted
# so a future clamp is visible in the snapshot instead of being read as loss.

# RFC 5424 structured data, e.g. [npblock ISADDR="100.64.0.10" PBLO="1024" ...]
SD = re.compile(r'(\w+)="([^"]*)"')

# IPFIX information elements we care about (RFC 8158 + the base registry).
IE_SRC4, IE_POSTNAT4, IE_NATEVENT = 8, 225, 230
IE_PORT_LO, IE_PORT_HI = 361, 362

# RFC 8158 natEvent code points.
EV_POOL_EXHAUST, EV_QUOTA = 12, 13
EV_BLOCK_ALLOC, EV_BLOCK_FREE = 16, 17


def ipstr(v):
    return "%d.%d.%d.%d" % ((v >> 24) & 255, (v >> 16) & 255, (v >> 8) & 255, v & 255)


class Percentiles:
    """A bounded reservoir of hold times, so the distribution costs fixed memory.

    Reservoir rather than a full list because an hour of churn can produce
    millions of blocks, and the point is the shape of the distribution, not
    every sample in it.
    """

    LIMIT = 20000

    def __init__(self):
        self.samples = []
        self.n = 0
        self.total = 0.0
        self.max = 0.0

    def add(self, v):
        self.n += 1
        self.total += v
        if v > self.max:
            self.max = v
        if len(self.samples) < self.LIMIT:
            self.samples.append(v)
        else:
            # Deterministic decimation: keep every k-th sample once full, so the
            # reservoir stays representative without a random source.
            if self.n % (self.n // self.LIMIT + 1) == 0:
                self.samples[self.n % self.LIMIT] = v

    def report(self):
        if not self.samples:
            return {"count": 0}
        s = sorted(self.samples)

        def pct(p):
            return round(s[min(len(s) - 1, int(len(s) * p / 100.0))], 3)

        return {
            "count": self.n,
            "mean": round(self.total / self.n, 3),
            "p50": pct(50), "p95": pct(95), "p99": pct(99),
            "max": round(self.max, 3),
        }


class Collector:
    @staticmethod
    def _udp_rcvbuf_errors():
        # The authority on receive-side loss. If this moves, the sender is
        # innocent: the datagrams arrived and the kernel dropped them because
        # this process did not drain fast enough. Without it, kernel overrun is
        # indistinguishable from the dataplane under-emitting, and a soak cannot
        # tell an attribution bug from a slow collector.
        try:
            with open("/proc/net/snmp") as f:
                lines = [l.split() for l in f if l.startswith("Udp:")]
            return int(lines[1][lines[0].index("RcvbufErrors")])
        except Exception:
            return -1

    def __init__(self, snap_path, ring_size):
        self.snap_path = snap_path
        self.ring = collections.deque(maxlen=ring_size)
        self.started = time.time()
        self.rcvbuf = {}
        self.seq = 0
        self.rcvbuf_err0 = self._udp_rcvbuf_errors()

        # Volume
        self.syslog_datagrams = 0
        self.ipfix_datagrams = 0
        self.syslog_bytes = 0
        self.ipfix_bytes = 0
        self.records = 0

        # Validation
        self.parse_errors = 0
        self.bad_version = 0
        self.bad_length = 0
        self.orphan_sets = 0        # data set whose template we never saw
        self.templates_seen = 0
        self.unknown_natevent = 0

        # Per-kind record counts, by syslog MSGID and by IPFIX natEvent
        self.by_msgid = collections.Counter()
        self.by_event = collections.Counter()

        # IPFIX sequence tracking, per observation domain
        self.seq_expected = {}
        self.seq_gaps = 0
        self.seq_gap_records = 0    # how many records the gaps account for
        self.seq_regressions = 0    # sequence went backwards (reorder or restart)

        # Block lifecycle, tracked PER SOURCE FORMAT.
        #
        # A soak runs syslog and IPFIX collectors side by side and both carry the
        # same events, so a single shared map double-counts every release and
        # reports the second one as an orphan. Keeping them apart also turns the
        # duplication into a free cross-check: the two formats must agree on how
        # many blocks were allocated and released, and a divergence is an
        # encoder bug rather than a volume problem.
        # Keyed by the EXTERNAL identity (ext, lo, hi) rather than by the
        # subscriber, because that is what makes the important check possible: a
        # range is owned by exactly one subscriber at a time, so the same range
        # appearing under a second subscriber while still live is the precise
        # failure this whole feature exists to prevent — misdelivered return
        # traffic and a log naming the wrong customer.
        self.live = {"syslog": {}, "ipfix": {}}   # src -> (ext, lo, hi) -> (sub, first seen)
        self.blocks_alloc = 0
        self.blocks_restate = 0
        self.blocks_free = 0
        self.blocks_conflict = 0
        self.blocks_orphan_free = 0
        self.conflicts = []       # bounded evidence for the write-up
        # Conflicts are only MEANINGFUL from a source whose stream we can verify
        # is complete.
        #
        # A conflict is inferred from absence: the range is still live under A,
        # so B claiming it looks like double allocation. Lose A's release record
        # and every later legitimate reuse of that range reports one. syslog is
        # one datagram per record (RFC 5426) where IPFIX batches ~36, so at high
        # rates the syslog socket sees ~36x the datagram rate and a
        # single-threaded collector drops far more of it — 13,052 "conflicts"
        # in a six-minute run, every one of them syslog-sourced, while IPFIX's
        # own sequence numbers showed 613 records lost.
        #
        # IPFIX carries sequence numbers, so its stream is verifiable and its
        # conflicts are real. syslog carries none, so its conflicts are reported
        # separately and never treated as evidence.
        self.conflict_by_src = {"syslog": 0, "ipfix": 0}
        self.hold = Percentiles()
        self.peak_live = 0
        self.by_source = {"syslog": collections.Counter(), "ipfix": collections.Counter()}

        self.templates = {}

    # --- syslog ---------------------------------------------------------
    def syslog(self, data):
        self.syslog_datagrams += 1
        self.syslog_bytes += len(data)
        try:
            txt = data.decode("utf-8", errors="replace")
            parts = txt.split(" ", 6)
            if len(parts) < 7:
                self.parse_errors += 1
                return
            msgid = parts[5]
            sd = dict(SD.findall(parts[6]))
        except Exception:
            self.parse_errors += 1
            return
        self.records += 1
        self.by_msgid[msgid] += 1
        self.ring.append(("syslog", msgid, sd.get("ISADDR", "-"),
                          sd.get("XSADDR", "-"), sd.get("PBLO", "-"), sd.get("PBHI", "-")))
        if msgid in ("PBADD", "PBACT"):
            self.block_alloc("syslog", sd.get("ISADDR"), sd.get("XSADDR"),
                             sd.get("PBLO"), sd.get("PBHI"))
        elif msgid == "PBDEL":
            self.block_free("syslog", sd.get("ISADDR"), sd.get("XSADDR"),
                            sd.get("PBLO"), sd.get("PBHI"))

    # --- ipfix ----------------------------------------------------------
    def ipfix(self, data):
        self.ipfix_datagrams += 1
        self.ipfix_bytes += len(data)
        if len(data) < 16:
            self.parse_errors += 1
            return
        ver, length, _exp, seq, dom = struct.unpack("!HHIII", data[:16])
        if ver != 10:
            self.bad_version += 1
            return
        if length != len(data):
            self.bad_length += 1
            return

        recs = self.ipfix_sets(data)
        self.check_sequence(dom, seq, recs)

    def ipfix_sets(self, data):
        """Walk the sets, decode data records, return how many there were."""
        off, n = 16, 0
        while off + 4 <= len(data):
            sid, slen = struct.unpack("!HH", data[off:off + 4])
            if slen < 4 or off + slen > len(data):
                self.parse_errors += 1
                return n
            body, end = off + 4, off + slen
            if sid == 2:
                self.template_set(data, body, end)
            elif sid >= 256:
                n += self.data_set(sid, data, body, end)
            # Set ID 3 (options templates) is not produced by this exporter.
            off = end
        return n

    def template_set(self, data, body, end):
        while body + 4 <= end:
            tid, cnt = struct.unpack("!HH", data[body:body + 4])
            body += 4
            fields = []
            for _ in range(cnt):
                if body + 4 > end:
                    self.parse_errors += 1
                    return
                eid, flen = struct.unpack("!HH", data[body:body + 4])
                body += 4
                if eid & 0x8000:
                    body += 4  # enterprise number
                    eid &= 0x7FFF
                fields.append((eid, flen))
            if any(f[1] == 0xFFFF for f in fields):
                # Variable-length IEs would make the record length dynamic. This
                # exporter emits none; refuse rather than mis-slice.
                self.parse_errors += 1
                return
            if tid not in self.templates:
                self.templates_seen += 1
            self.templates[tid] = fields

    def data_set(self, sid, data, body, end):
        tmpl = self.templates.get(sid)
        if tmpl is None:
            self.orphan_sets += 1
            return 0
        reclen = sum(f[1] for f in tmpl)
        if reclen <= 0:
            self.parse_errors += 1
            return 0
        n = 0
        while body + reclen <= end:
            vals, o = {}, body
            for eid, flen in tmpl:
                vals[eid] = int.from_bytes(data[o:o + flen], "big")
                o += flen
            body += reclen
            n += 1
            self.records += 1
            ev = vals.get(IE_NATEVENT, -1)
            self.by_event[ev] += 1
            sub = ipstr(vals.get(IE_SRC4, 0))
            ext = ipstr(vals.get(IE_POSTNAT4, 0))
            lo, hi = vals.get(IE_PORT_LO), vals.get(IE_PORT_HI)
            self.ring.append(("ipfix", ev, sub, ext, lo, hi))
            if ev == EV_BLOCK_ALLOC:
                self.block_alloc("ipfix", sub, ext, lo, hi)
            elif ev == EV_BLOCK_FREE:
                self.block_free("ipfix", sub, ext, lo, hi)
            elif ev not in (EV_POOL_EXHAUST, EV_QUOTA):
                self.unknown_natevent += 1
        return n

    def check_sequence(self, dom, seq, recs):
        """The sequence is the count of data records sent BEFORE this message.

        So the next message's sequence must equal what we have counted so far.
        Anything higher is a gap the network or the kernel ate; anything lower is
        a reorder or an exporter restart.
        """
        exp = self.seq_expected.get(dom)
        if exp is None:
            self.seq_expected[dom] = seq + recs
            return
        if seq > exp:
            self.seq_gaps += 1
            self.seq_gap_records += seq - exp
        elif seq < exp:
            self.seq_regressions += 1
        self.seq_expected[dom] = max(exp, seq + recs)

    # --- block lifecycle ------------------------------------------------
    def block_alloc(self, src, sub, ext, lo, hi, restate=False):
        """Record an allocation, or restate one that is already live.

        IPFIX carries interim re-logs as natEvent 16, the same code point as a
        fresh allocation, because RFC 8158 has no "block active" point — Juniper's
        PORT_BLOCK_ACTIVE is a vendor concept. So 16 means "this block is live",
        and the right collector behaviour is an upsert. Syslog does distinguish
        PBADD from PBACT, which is what makes the two formats cross-checkable:
        ipfix alloc should equal syslog PBADD + PBACT.
        """
        if sub is None or lo is None or hi is None:
            return
        key = (str(ext), str(lo), str(hi))
        live = self.live[src]
        prev = live.get(key)
        if prev is not None and prev[0] != str(sub):
            # THE failure mode. One external range, two subscribers, both live.
            self.blocks_conflict += 1
            self.conflict_by_src[src] += 1
            if len(self.conflicts) < 50:
                self.conflicts.append({"src": src, "range": key,
                                       "held": prev[0], "claimed": str(sub)})
        if prev is None:
            self.blocks_alloc += 1
            self.by_source[src]["alloc"] += 1
            live[key] = (str(sub), time.monotonic())
        else:
            # Already live: an interim restatement, or the duplicate a second
            # collector format produces. Keep the ORIGINAL time so the hold-time
            # distribution measures the block's real life, not the last mention.
            self.blocks_restate += 1
            self.by_source[src]["restate"] += 1
        n = sum(len(v) for v in self.live.values())
        if n > self.peak_live:
            self.peak_live = n

    def block_free(self, src, sub, ext, lo, hi):
        if sub is None or lo is None or hi is None:
            return
        key = (str(ext), str(lo), str(hi))
        self.blocks_free += 1
        self.by_source[src]["free"] += 1
        prev = self.live[src].pop(key, None)
        if prev is None:
            # A release for a block this source never reported allocated.
            # Expected only for blocks that predate the collector; anything else
            # is a genuine hole in that format's stream.
            self.blocks_orphan_free += 1
            return
        if prev[0] != str(sub):
            self.blocks_conflict += 1
            self.conflict_by_src[src] += 1
            if len(self.conflicts) < 50:
                self.conflicts.append({"src": src, "range": key, "held": prev[0],
                                       "released_by": str(sub)})
        self.hold.add(time.monotonic() - prev[1])

    # --- output ---------------------------------------------------------
    def snapshot(self):
        now_err = self._udp_rcvbuf_errors()
        self.seq += 1
        return {
            # ABSOLUTE, not relative. uptimeSec alone made a snapshot's AGE
            # unknowable: when this process was killed 27 minutes into the hour
            # and never restarted, the file it left behind stayed present,
            # parseable and full of plausible numbers, and the harness read it as
            # current state for the rest of the run. A reader needs a wall clock
            # and a heartbeat to tell a live collector from its corpse.
            "snapshotUnix": round(time.time(), 1),
            "pid": os.getpid(),
            "seq": self.seq,
            "uptimeSec": round(time.time() - self.started, 1),
            # Receive-side truth, so gaps are attributed to the right side.
            "kernel": {"rcvbufBytes": dict(self.rcvbuf),
                       "udpRcvbufErrorsDelta": (now_err - self.rcvbuf_err0
                                                if now_err >= 0 and self.rcvbuf_err0 >= 0
                                                else -1)},
            "records": self.records,
            "syslog": {"datagrams": self.syslog_datagrams, "bytes": self.syslog_bytes,
                       "byMsgid": dict(self.by_msgid)},
            "ipfix": {"datagrams": self.ipfix_datagrams, "bytes": self.ipfix_bytes,
                      "byNatEvent": {str(k): v for k, v in self.by_event.items()},
                      "templatesSeen": self.templates_seen,
                      "orphanSets": self.orphan_sets,
                      "seqGaps": self.seq_gaps,
                      "seqGapRecords": self.seq_gap_records,
                      "seqRegressions": self.seq_regressions},
            "validation": {"parseErrors": self.parse_errors,
                           "badVersion": self.bad_version,
                           "badLength": self.bad_length,
                           "unknownNatEvent": self.unknown_natevent},
            "blocks": {"alloc": self.blocks_alloc, "restate": self.blocks_restate,
                       "free": self.blocks_free,
                       "liveNow": sum(len(v) for v in self.live.values()),
                       "peakLive": self.peak_live,
                       "bySource": {k: dict(v) for k, v in self.by_source.items()},
                       "conflicts": self.blocks_conflict,
                       "conflictsBySource": dict(self.conflict_by_src),
                       # The only number worth alerting on: IPFIX conflicts, and
                       # only while its sequence stream is gap-free. Anything
                       # else is inference over a lossy channel.
                       "conflictsVerified": (self.conflict_by_src["ipfix"]
                                             if self.seq_gaps == 0 else -1),
                       "conflictSample": self.conflicts[:5],
                       "orphanFree": self.blocks_orphan_free,
                       "holdSeconds": self.hold.report()},
            "recentSample": list(self.ring)[-20:],
        }

    def write(self):
        # Truncate-and-rewrite through a temp file, so a reader never sees a
        # half-written snapshot and the file never grows.
        tmp = self.snap_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.snapshot(), f, indent=1)
            # Trailing newline. Without it a reader that concatenates this
            # file with anything else sees "}@@MARKER" on one line -- which is
            # exactly how the harness lost a section and read the collector as
            # UNAVAILABLE for an entire run.
            f.write("\n")
        os.replace(tmp, self.snap_path)


def main():
    if len(sys.argv) < 4:
        sys.exit("usage: soak-collector.py <syslog_port> <ipfix_port> <snapshot> [ring]")
    sport, iport, snap = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    ring = int(sys.argv[4]) if len(sys.argv) > 4 else 1000

    c = Collector(snap, ring)
    socks = []
    for port in (sport, iport):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RCVBUF)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.setblocking(False)  # so a ready socket can be drained to EAGAIN
        # getsockopt reports twice the usable size (kernel bookkeeping overhead).
        c.rcvbuf[port] = s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) // 2
        socks.append(s)
    ss, si = socks

    def bye(*_):
        c.write()
        sys.exit(0)

    signal.signal(signal.SIGTERM, bye)
    signal.signal(signal.SIGINT, bye)

    c.write()
    last = time.time()
    while True:
        # A one-second timeout and NO idle exit: a soak has quiet stretches by
        # design (block logging is quiet when blocks are long-lived), and a
        # collector that exits during one records nothing for the rest of the
        # run and says nothing about it.
        r, _, _ = select.select([ss, si], [], [], 1.0)
        for s in r:
            # DRAIN, do not take one. Reading a single datagram per select() put
            # a syscall in front of every record and could not keep up with the
            # syslog channel, which sends one datagram per record where IPFIX
            # batches ~36. The kernel dropped the difference. Bounded per pass so
            # a flood on one socket cannot starve the other or the snapshot timer.
            for _ in range(DRAIN_BURST):
                try:
                    data, _ = s.recvfrom(65535)
                except BlockingIOError:
                    break
                except Exception:
                    c.parse_errors += 1
                    break
                if s is ss:
                    c.syslog(data)
                else:
                    c.ipfix(data)
        now = time.time()
        if now - last >= SNAPSHOT_EVERY:
            c.write()
            last = now


if __name__ == "__main__":
    main()
