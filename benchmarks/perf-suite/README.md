# Forwarding-throughput perf suite

A repeatable benchmark of **forwarding throughput** (64-byte packets per
second, in one interface and out another) for three systems — the **Linux
kernel**, **teraplane** (our software), and **VPP** — across **1/2/4/6 RX queues**,
plus teraplane feature variants (SNAT, PAT, ACL). One command, one CSV out.

The intent is a regression gate: run it now and then (ideally per PR / commit)
and diff the result against a committed baseline with `compare.py`.

## Topology

Router-on-a-stick on the 3-box 10G rig (ixgbe/X550):

```
  ash-3  ──VLAN 2131──▶  ash-1 (router under test)  ──▶  ash-2
  AF_XDP generator        forwards in one VLAN,             AF_XDP sink
  ~13.6 Mpps, 64B         out via a route                   (no kernel-stack cap)
  4096 flows
```

Throughput is read from the **router's own NIC MAC counters**
(`tx_pkts_nic` = forwarded, `rx_pkts_nic` = offered, `rx_missed_errors` =
ring overflow), so every system is measured on exactly the same basis
regardless of how it moves packets.

## Run it

```bash
sudo ASH2=192.0.2.9 ASH3=192.0.2.17 benchmarks/perf-suite/run.sh
```

`ASH2` and `ASH3` are the management addresses of the two peer hosts and have
no default. ssh logs in with your keys, or with the password in `SSHPASS` if
you set it. Every other knob is an environment variable too (defaults shown):

| var | default | meaning |
|---|---|---|
| `SYSTEMS`  | `kernel teraplane`           | which systems (add `vpp` — but it's flaky here, see Known issues) |
| `QUEUES`   | `1 2 4 6`               | RX-queue counts |
| `FEATURES` | `baseline snat pat acl` | Teraplane variants (each processes every packet) |
| `PKTSIZE`  | `64`                    | packet size (64B is the pps stress) |
| `DUR`      | `12`                    | seconds per measurement |
| `REPS`     | `2`                     | repetitions per point |
| `OUT`      | `results/perf-<ts>-<commit>.csv` | output CSV |

Examples:

```bash
# quick smoke test — Teraplane baseline, one queue
SYSTEMS=teraplane QUEUES=1 FEATURES=baseline DUR=6 REPS=1 sudo benchmarks/perf-suite/run.sh

# full run including VPP
SYSTEMS="kernel vpp teraplane" sudo benchmarks/perf-suite/run.sh

# just the NAT features across queues
FEATURES="baseline snat pat" sudo benchmarks/perf-suite/run.sh
```

At the end it prints a pivot table (median forwarded Mpps, rows =
system/feature, columns = queues) and writes the CSV.

## Teraplane feature variants

Each variant is a teraplane config that processes **every** test packet, so its
cost shows up directly:

| feature | what it does |
|---|---|
| `baseline` | plain L3 forwarding |
| `snat`     | 4096 static 1:1 NAT rules — every private source (10.0.0.0/20) translated to a public alias |
| `pat`      | stateful masquerade — the whole /20 behind one address (a session per flow) |
| `acl`      | a 50-term ingress filter the traffic scans in full before the default permit |
| `irb`      | VLAN 2131 bridged into a domain whose BVI is the gateway (its MAC = ash-1's); every packet is bridged up to the BVI, routed, and forwarded out — the L2↔L3 crossing (docs/DESIGN-IRB.md) |

(DNAT/port-forward isn't a throughput variant: inbound DNAT doesn't match the
outbound test flow, and its per-packet cost equals a static-NAT lookup, which
`snat` already covers.)

## Output (CSV)

One row per `(system, feature, queues, pktsize, rep)`:

```
ts,commit,system,feature,queues,pktsize,rep,
offered_mpps,router_missed_mpps,forwarded_mpps,delivered_mpps,sink_missed_mpps,
loss_pct,busy_cores,mpps_per_busy_core,hot_cores
```

`forwarded_mpps` is the headline. `busy_cores` (sum of per-core utilisation
from mpstat) and `mpps_per_busy_core` let you separate a CPU wall from the
~12.3 Mpps single-port wall. `hot_cores` lists cores >15% busy for sanity.

## Tools

```bash
# pretty pivot table from any run
benchmarks/perf-suite/summarize.py results/baseline.csv

# regression check: fail (exit 1) if any point dropped > threshold
benchmarks/perf-suite/compare.py results/baseline.csv results/perf-<new>.csv --threshold 0.05
```

`results/baseline.csv` is committed as the reference. Regenerate it when a
change is a legitimate, understood performance shift.

## Hardware-free gate: memif (no NIC / root / lab)

The rig above needs three boxes and a 10G NIC. For a gate that runs **anywhere**
(a laptop, CI), the `memif` shared-memory interface drives the *same* forwarding
graph over in-memory rings (see `docs/DESIGN-MEMIF.md`). Single-core throughput
is the most sensitive per-packet-ns detector, so it makes a tight regression
gate:

```bash
# one-command gate: measure now, compare to the committed baseline, exit 1 on regression
benchmarks/perf-suite/memif-gate.sh --threshold 0.08

# just emit CSV rows (system=memif) in the standard perf-suite format
benchmarks/perf-suite/memif-bench.sh results/memif-<new>.csv
benchmarks/perf-suite/compare.py memif-baseline.csv results/memif-<new>.csv
```

`memif-baseline.csv` is the committed reference (~14 Mpps/core here). It flows
through the same `compare.py` gate as the hardware runs. For a scaling study
(aggregate across cores — ~90 Mpps on a 12-core box; the copy path is the
ceiling, zero-copy is the lever), run `TERAPLANE_SCALE=1 go test ./internal/memif
-run TestMemifScaling -v`.

## Reading the numbers

* **Single queue is CPU-bound** and **placement-noisy** on this box (a worker
  core is the wall; results swing with turbo/SMT). The trustworthy signals are
  *same-run* deltas (e.g. baseline vs a feature at the same queue count) and
  the multi-queue ceiling.
* **3+ queues hit the ~12.3 Mpps single-10G-port wall** (RX+TX on one port),
  not a CPU limit — every stateless config lands there. This is where "does
  the feature still scale?" is answered.
* Teraplane's stateless features (baseline, snat, acl) and stateful PAT all reach
  that ceiling; the per-feature cost only appears single-queue.

## Requirements / rig

* Run as **root** on ash-1 (raw NIC access, ethtool, IRQ affinity).
* Peers reachable: ash-3 generator (`/tmp/tera-sender`), ash-2 sink
  (`/tmp/teraplane-xdpsink`), driven over SSH.
* The suite **stops `tailscaled-afxdp`** (it owns eno2's XDP hook) and leaves
  it down; it disables GRO during the run and restores it after.
* It builds `teraplane` + `teractl` into `/tmp/teraplane-perf` each run.

## Known issues

* **VPP is opt-in and does not measure reliably in this automated sweep.**
  On this ixgbe/kernel, VPP's `af_xdp` bring-up is fragile: it only forwards
  when created against a freshly-reset NIC (`ip link down/up`) with **no
  traffic flowing** during setup, and any channel change or in-flight flood
  desyncs its fill ring into **empty UMEM chunks** (all-zero, wrong-length
  buffers → `l3 mac mismatch`, `ip4 length < 20`, `llc unknown ssap/dsap`,
  0 forwarded). A queue-changing sweep with a running generator can't give it
  that clean bring-up, so the VPP phase here comes back **~0 across the
  board** — that's a harness/rig limitation, **not** VPP's real performance,
  and it's why VPP is left out of the default `SYSTEMS`. teraplane's zero-copy on
  the *same* NIC is robust to all of this, which is itself telling.

  **VPP's real capability, measured by hand (clean reset, no traffic during
  bring-up), is ~12 Mpps zero-copy at 4 queues — on par with Teraplane** (and
  1.2/2.7/4.8 Mpps in copy mode). To reproduce: stop the sender, `ip link set
  eno2 down; up`, set channels, start VPP, `create interface af_xdp … xdp0`
  (zero-copy is the default; add `no-zero-copy` for copy mode), bring the
  interface up, wait ~10 s for the link flap, *then* start the generator and
  measure; check `vppctl -s /run/vpp-teraplane/cli.sock show errors` is clean.
  `SYSTEMS="kernel vpp teraplane"` runs the phase, but expect ~0 unless the rig
  cooperates.
* **6-queue placement is best-effort.** A 6-core box can't give 6 workers and
  6 IRQ cores dedicated physical cores; at 6q there is some SMT contention.
  It doesn't matter much — 6q is port-bound.
