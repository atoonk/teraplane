# tailscale-100g: the Tailscale forwarding regression check

This is the committed form of the harness that measured the TX-encrypt
campaign (docs/RESULTS-TAILSCALE-HEAD2HEAD.md, rounds 66-121). It answers one
question, repeatably: **does this build of the router still forward Tailscale
traffic at the rates the campaign proved?** It is a regression gate, not an
exploration tool.

## Topology

```
 origin ----------------- 100G VLAN ----------------- clients
 teractl AF_XDP paced        |                        tsswarm 32-node fleet
 generator, 48 queues        |                        (-inject -afxdp -rx-fastpath)
 + trickle sink on lo     router                      + localcontrol (control
                        teraplane under test               plane on the MGMT net)
                        AF_XDP zerocopy, 48 queues
                        ts0: transport dataplane, WireGuard terminated
                        in the dataplane, TX fastpath armed
```

The generator offers pre-addressed inner UDP toward the fleet's tailscale
addresses; the router encrypts and forwards; the fleet decrypts inline
(`-rx-fastpath`) and counts. Rates are read from **NIC MAC counters on the
router and the client box, bracketed in one synchronized window** - never from
any sender's idea of "sent".

## Run it

```bash
cp rig.env.example rig.env   # fill in hosts + password; rig.env is gitignored
. rig.env
./validate.sh                # ~15 min: build, deploy, fleet up, 15M + 3x20M, gate
```

No host, address, or credential is committed in this directory; everything
comes from `rig.env`. Self-check before committing changes here:
`git grep -nE 'sshpass -p [^"$]' benchmarks/tailscale-100g` must hit nothing.

## What to expect (the reference rig: 48-core EPYC, mlx5 100G)

| test | expectation | source |
|---|---|---|
| 15M offered | **lossless** (loss < 0.1%; reference: 14.996M delivered, oob 531/s) | campaign close, round 121 |
| 20M offered | **17-18M delivered** (median of 3 rungs; campaign A/B mean 17.26M, best rung 18.06M) | round 121 A/B, 6 fresh fleets |
| CPU | ~50-57% busy over 48 cores at 20M | same |

The slow path (TX fastpath off) does not degrade, it collapses (322k -> 15k
as offered rises); the TX fastpath is ON BY DEFAULT for exactly that reason
(docs/RESULTS-TAILSCALE-TX-DEFAULT.md). `validate.sh` still arms
`TERAPLANE_WG_TX_FASTPATH=1` explicitly so the arm is pinned even if the
default ever moves. The functional twin
of this benchmark - packets through a real tunnel with the fastpath counters
asserted - runs in every `synthetic-e2e-tests` sweep (scenarios 362/363).

## 2026-08-17: the baseline expectations above predate the ordering fixes

The WireGuard encrypt campaign found that this rig's headline configuration
was reordering each peer's nonce stream past the 8128-packet replay window
(round-robin outer queues + 256-packet encrypt batches; see
docs/RESULTS-WIREGUARD-100G.md, "What this campaign found"). This harness's
fleet does not enforce replay, so the 15M-lossless / 17-18M numbers include
traffic a real client would have silently dropped.

With the fixes (destination-affine outer queues + 128 batch cap, commits
f451fc1/4c7af5d), measured on this rig with interleaved knob-only A/B:

| config | 20M offered delivers | 15M offered delivers |
|---|---|---|
| pre-fix knobs (rr/256, reference) | 17.5M | (lossless historically) |
| fixed, drain unpaced | 12.3-12.6M | 12.26M |
| fixed, drain paced 256 (committed default) | 10.5-11.9M | - |

The same fixed code delivers 18.6M at 20M offered on static WireGuard, so the
~12.5M wall is specific to the tailscale peer path and is unexplained; the
gate.py baseline is therefore STALE until that is understood and a new
baseline is committed. Do not treat a sub-15M reading as a fresh regression
against these numbers.

## The noise model, or: a low reading is an A/B trigger, not a verdict

Two kinds of noise are REAL on this rig, and the gate is shaped around them:

- a single 20M rung swings about **±9%**;
- whole fleets vary in quality per bring-up: two consecutive fleet MEANS can
  sit below the historical band with nothing wrong. The campaign's closing
  validation did exactly this (16.2M, then 16.6M) and the interleaved A/B
  then showed the build was +1% vs known-good.

So `gate.py` never fails a build on 20M throughput alone:

| stage | check | verdict |
|---|---|---|
| 0 | capture stale, or conservation residual >= 5% | rung VOID (all void = INVALID, exit 3) |
| 1 | 15m rung loss >= 0.1% | **FAIL** (exit 1) - loss at 15M is a defect, not noise |
| 2 | median(20m) >= 90% of baseline median | PASS (exit 0) |
| 2 | median(20m) < 90% of baseline median | **SUSPECT** (exit 2) - run `ab.sh` |

`ab.sh` is the arbiter: six interleaved fresh-fleet bring-ups (A,B / B,A /
A,B), two 20M rungs each, hash-gated installs. Overlapping spreads with a
small mean delta = NULL, the suspect build is fine, and the low validate run
was fleet noise. A consistent gap = a real regression: bisect from there.

```bash
RIG_BIN_A=/path/known-good-teraplane RIG_BIN_B=/path/suspect-teraplane ./ab.sh
```

## The conservation ledger (why these numbers are trustable)

`capture.sh` reads every router counter in ONE remote shell at instant A and
again at instant B, so all deltas share one window; the client NIC counter is
bracketed over the same wall-clock window. `analyze.py` then requires the
ledger to close: `rx_phy = writeIDs + oob + discards` within 5%, else the rung
is declared not-synchronized and VOID (the freshness guard likewise voids a
rung whose capture silently failed and left the previous rung's files behind).
A rung that fails the ledger is not a bad result - it is NOT a result.

## Files

| file | job |
|---|---|
| `validate.sh` | the regression check: build HEAD, deploy hash-gated, 15M + 3x20M, CSV, gate |
| `ab.sh` | interleaved binary A/B (the SUSPECT arbiter) |
| `fleet-up.sh` | fresh control server, router, origin sink, 32-client fleet, route approval |
| `capture.sh` / `analyze.py` | synchronized window + ledger (ported intact from the campaign) |
| `gate.py` | the two-stage verdict table above |
| `baseline.csv` | committed reference: the campaign-close 15M row + the six A/B known-good 20M rungs. Regenerate only for a legitimate, understood performance shift - and never from a single run (one fleet's spread is the reason this rule exists) |
| `router.conf.tmpl`, `startctl.sh`, `lib.sh`, `rig.env.example` | rig plumbing; all hosts/credentials via env |

## Rig facts that cost real time (do not relearn these)

- **queues must equal the NIC channel count** or RSS delivers flows to queues
  the dataplane never bound, and they vanish with no counter.
- The ntuple steer (WireGuard port to its own queue, RSS over the rest) is
  what prevents the TX disco collapse; `validate.sh` installs it after the
  fleet is up.
- Fleet bring-up order matters: sessions are established client-initiated
  with a 20pps trickle BEFORE load; no router restart after the fleet is up.
- Fresh localcontrol every run, with the zombie-kill dance in `startctl.sh`:
  a stale node table sends the route approval to a dead registration and the
  fleet silently drops everything as disallowed-source.
- The origin needs the `100.64.0.0/10 via <router>` route back, or replies
  exit the management NIC silently.
