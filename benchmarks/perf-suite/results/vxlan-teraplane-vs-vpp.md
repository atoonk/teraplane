# VXLAN encap: Teraplane vs VPP (software, single core, AMD EPYC 4244P)

Reproduce: Teraplane `go test ./internal/dataplane -bench BenchmarkVXLANEgress` (compute)
and `./internal/memif -bench BenchmarkMemifVXLANEncap` (real memif I/O); VPP
`sudo benchmarks/perf-suite/vxlan-vpp-setup.sh`. Cycles via `perf stat -e cycles`.

## Headline — cycles/packet is the fair metric (frequency- and I/O-independent)

|                         | datapath cycles/pkt | one-core gen+encap |
|-------------------------|--------------------:|-------------------:|
| Teraplane (before)           | ~279                | 17.3 Mpps @5.13GHz |
| Teraplane (incremental csum) | ~230                | 19.3 Mpps @5.13GHz |
| Teraplane (+untagged fast-path) | ~224             | 19.8 Mpps @5.13GHz |
| **VPP**                 | **~86**             | 35 Mpps @3.38GHz   |

Teraplane is ~**2.6x** VPP's cycles/packet on the encap datapath (was 3.2x): two cheap
wins (incremental outer-IP checksum, untagged-inner hash fast-path) took the total
cycles/pkt from 303 -> 261 (-14%).

NB the 35-vs-9.5 Mpps first impression was NOT apples-to-apples: VPP's 35 has a
cheap `pg` generator and NO I/O; Teraplane's 9.5 (now 10.3) is through REAL memif rings
(shared-mem RX+TX on both sides). Teraplane also ran at 5.13GHz boost vs VPP's 3.38GHz,
which shrinks the raw-pps gap relative to the true cycle gap.

## Why VPP is faster (per-node clocks/packet)

| node                | VPP clocks | Teraplane equiv (of ~279)     |
|---------------------|-----------:|--------------------------|
| vxlan encap + hash  | 33.8       | ~109 (encapVXLAN4 + flowHash4 + vxlanSrcPort + innerL3Off) |
| ip4-rewrite         | 14.3       | ~39                      |
| l2 (in/learn/fwd/out)| 32.3      | ~41                      |
| eth-input           | 6.0        | ~14                      |

Root causes:
1. **VPP hand-vectorizes 4 packets/node with prefetch**; Teraplane calls a Go function
   per node and processes packets one at a time (bounds checks, no prefetch). This
   is the structural ~2x and shows up as per-node dispatch overhead everywhere.
2. **encapVXLAN4 recomputed the full IP checksum every packet** — FIXED
   (incremental, -12% overall).
3. **Per-packet inner-flow reparse** (innerL3Off tag-walk + flowHash4) for the
   ECMP source-port entropy; VPP folds its hash into the encap node.
4. Go overheads: slice-header bounds checks, GC-safe writes, no manual prefetch.

## Levers (not yet done)
- 4-wide vectorized encap loop with prefetch (the big structural one).
- Gate the entropy hash when the underlay has no ECMP (behavior change).

## Context: does it matter?
Teraplane's VXLAN compute (10-19 Mpps/core) is already **~3-5x above the real NIC I/O
ceiling** (~3-4 Mpps/core AF_XDP on the 10G rig). For real deployments Teraplane is
NIC-bound, not encap-bound — the gap is real but largely academic unless targeting
DPDK-class I/O. Worth the cheap wins; the vectorization rewrite is only justified
if we go for line-rate on 100G-class hardware.

---

# Cycle-budget investigation: accounting for the 261→86 gap

Measurement-driven, benchmark-only (`internal/dataplane/vxlan_fused_bench_test.go`).
A **fused** path does byte-identical VXLAN forwarding work in one loop, bypassing
graph/node transitions; controlled variants isolate each structural cost. Numbers
are cycles/packet (perf, harness-subtracted), AMD EPYC 4244P, single core.

## Cycle budget (Teraplane graph datapath = 232 cyc/pkt; VPP = 86)

| cost                          | cyc/pkt | share | how it's recovered |
|-------------------------------|--------:|------:|--------------------|
| **graph node-dispatch plumbing** | **77** | **33%** | fuse the recirculated nodes |
| per-packet outer ip4-lookup   | 30      | 13%   | cache the tunnel's underlay adjacency |
| fn-call boundaries (encap/rewrite) | 19  | 8%    | inline |
| entropy hash (flowHash+tagwalk)| 22     | 9%    | (needed for ECMP; hard) |
| bounds checks (graph-wide)    | ~27     | ~11%  | fewer buffer re-slices (fusing) |
| core arithmetic (encap/l2/rewrite) | ~57 | ~25% | irreducible-ish |

Ladder (each removes one cost): Graph **232** → FusedCall (no plumbing) **156** →
CachedAdj (no per-pkt lookup) **126** → FusedInline (no fn boundaries) **107** →
NoEntropy **84**.

## Key results
- **Graph/node dispatch is the #1 cost: 77 cyc/pkt (33%).** Fusing the VXLAN
  egress recirculation (l2-output→ip4-lookup→ip4-rewrite) recovers most of it.
- **Caching the tunnel's underlay adjacency saves 30 cyc (13%)** — the tunnel
  always targets one remote VTEP, so the per-packet outer FIB lookup is redundant.
- **The fused lower bound is ~107 cyc/pkt** (byte-identical, entropy on) vs VPP 86
  — a ~1.25x residual that is essentially the entropy hash (22) + Go overheads.
- **NEGATIVE: 4-wide manual batching was WORSE (-4.4 cyc).** Go + the OOO core
  already extract the ILP; manual VPP-style quad-loop staging just adds overhead.
  A broad vector-engine redesign is NOT justified for this gap.
- Bounds checks cost ~27 cyc/pkt in the multi-node graph but ~0 once fused.

## Recommendation (smallest change, biggest measured win)
A **VXLAN-specific fused egress path**: one node that does encap + outer resolution
(cached per-tunnel adjacency) + ip4-rewrite in a single loop, instead of
recirculating through separate l2-output / ip4-lookup / ip4-rewrite nodes.
Projected: **232 → ~107-130 cyc/pkt (~1.8-2.2x)**, landing within ~1.25-1.5x of
VPP — WITHOUT touching the general graph architecture or single-path forwarding.

Answering the four framings:
1. **VXLAN-specific batched node — YES, this is the recommendation** (biggest win,
   smallest blast radius).
2. General graph-dispatch improvement — would help every feature (the 77 cyc is
   generic), but larger/riskier; a separate track, not required to close this gap.
3. Broader vector-engine redesign — NO (4-wide measured worse; Go/OOO floor).
4. Go/compiler floor — real, but only the last ~1.25x (107 vs 86); not the lever.

---

# Prototype: fused egress node (TERAPLANE_VXLAN_FUSED, off by default)

l2-output does encap + underlay-adjacency resolve + outer rewrite in one step,
straight to tx (skipping the l2-output→ip4-lookup→ip4-rewrite recirculation); a
per-frame memo resolves the tunnel's underlay adjacency once per (tunnel, fib).
Byte-identical (known-unicast + BUM flood). Fast/slow split: only the
fully-resolved single-path unicast underlay is fused; ECMP/incomplete/midchain
fall back to the graph path.

## Measured (BenchmarkVXLANExpGraph, single core)
| | cyc/pkt |
|---|--:|
| baseline (recirculating) | 247.6 |
| fused, node-fusion only (memo off) | 225.9  (−22) |
| **fused + adjacency memo** | **211.5  (−36, −15%)** |

Compute −14%; memif end-to-end 10.2 → 11.0 Mpps (+7%, I/O dilutes it).

## Reality check vs the projection
The earlier ~2x projection was wrong. The isolated fused bench removed ALL six
graph nodes; an in-graph node can only remove the two recirculated hops
(ip4-lookup, ip4-rewrite). So the achievable in-graph win is ~15%, NOT ~50%.
Getting near the isolated ~107 lower bound would require collapsing the whole
eth-input→l2-input→l2-output→encap→rewrite→tx pipeline into one monolithic node —
a large change that sacrifices graph modularity and still lands at ~1.25x VPP
(entropy + Go floor). So: the fused node is a real, contained ~15%; materially
closing the gap to VPP is not available cheaply.

## Reusable abstraction that emerged (NOT built — flagged per request)
The fast path splits cleanly along one seam:
- **VXLAN-specific:** `encapVXLAN4` (the outer-header template + inner-flow entropy).
- **Generic tunnel/midchain infra:** everything else — "resolve the tunnel's
  FIXED outer destination once (cached underlay adjacency), then inline
  ip4-rewrite and go straight to tx." That is exactly a *bound midchain*: a B2
  midchain adjacency that caches its resolved underlay forwarding because its
  outer dst never varies per packet. GRE / IP-in-IP would reuse it unchanged,
  passing only their own encap function.

The natural small abstraction, if pursued later: a cached underlay adjacency on
the midchain (resolve-once + FIB-generation invalidation) + a shared
`fusedMidchainEgress(encap, ...)` the per-tunnel encap plugs into. Deliberately
NOT generalized now (no second tunnel type yet).

---

# Investigation CLOSED — outcome and disposition

The gated production fast path was **removed** (the normal graph path is the
single implementation again). Measured outcome that informed the call:
**~15% dataplane cycles/pkt (247.6 → 211.5) and ~7% memif throughput
(10.2 → 11.0 Mpps)** — but this did NOT move the real deployment ceiling, which
is NIC/AF_XDP I/O-bound (~3–4 Mpps/core), well below Teraplane's VXLAN compute. A
permanent fast/slow-path split in l2-output was not worth that gain.

**Preserved:**
- The benchmark-only fused experiment + differential methodology:
  `internal/dataplane/vxlan_fused_bench_test.go` (fused path proven byte-identical
  to the graph via `TestVXLANFusedByteIdentical` / `TestVXLANFusedInlineByteIdentical`;
  the full `BenchmarkVXLANExp*` ladder for the cycle budget).
- This cycle-budget writeup and the VPP harness (`vxlan-vpp-setup.sh`).
- The bound-midchain insight (above).

**To revive** (if a compute-bound workload later justifies it): the full gated
production implementation is at **commit `fedee61`** ("vxlan: prototype fused
egress fast path behind TERAPLANE_VXLAN_FUSED"). It is byte-identical, has the
fast/slow split, and reintroducing it is a clean cherry-pick. The larger lever
(collapsing the whole L2→tx pipeline into one node) and the reusable
"bound midchain" abstraction are the paths to go beyond ~15%.
