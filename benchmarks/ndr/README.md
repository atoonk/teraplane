# No-drop-rate search

`find-rate.sh` binary-searches the highest offered rate a path carries without
losing packets. It drives `teractl traffic gen` and `teractl traffic sink` and
reads their `-json` output.

## Why a search instead of a ladder

Every other sweep in this repo offers a fixed set of rates and reports what came
back. That has two problems the campaign kept running into:

- The answer is a bracket, not a number. "Clean at 2M, lossy at 3M" cannot be
  compared against another arm measured on a different ladder.
- Several paths here are bimodal. A single run at a fixed rate lands in one mode
  or the other, and the ladder has no way to tell you that happened.

An NDR is one number, it is what network equipment is specified by, and with
`--repeat` it refuses to certify a rate that only passes sometimes.

## Use

```bash
./find-rate.sh \
  --sink 'sudo teractl traffic sink vethB -json -duration 14s' \
  --gen  'sudo teractl traffic gen vethA -json -pps {PPS} -size 128 -duration 10s' \
  --max 4m --repeat 3 --csv results/veth-128b.csv
```

`{PPS}` in the generator command is replaced with the rate being tried. Because
both sides are whole commands, the sink can live anywhere:

```bash
  --sink 'ssh sink-host sudo teractl traffic sink eno2 -json -duration 14s'
```

| Option | Meaning |
| --- | --- |
| `--max` | Top of the search range (`k`/`m`/`g` suffixes). Checked first. |
| `--min` | Bottom of the range, if you already know a rate that is clean. |
| `--precision` | Stop once the bracket is this many percent wide (default 2). |
| `--tolerance` | Loss percentage that still counts as no-drop (default 0). |
| `--repeat` | Trials per rate. Every one must be clean (default 1). |
| `--settle` | Seconds between starting the sink and the generator (default 2). |
| `--csv` | Append every probe, so the whole curve is kept, not just the answer. |

## Two rules the search depends on

**The sink starts first and outlives the generator.** The sink counts a gap from
sequence number 0, so one that joins late reports everything it missed as loss
and every rate looks lossy. Give the sink a duration longer than the generator's
plus `--settle`; the script starts them in the right order for you.

**A rate the generator could not produce proves nothing.** If the generator falls
more than 5% short of what it was asked for, the probe is reported `gen-limited`
and never counted as a pass. Seeing those near the top of the range means the
generator is the limit, not the path, and the answer is to add generator queues
or workers rather than to believe the number.

## Checking the search itself

```bash
./selftest.sh
```

Runs the search against a modelled path with a knee we chose, in a few seconds,
with no root and no NIC, and checks it finds it. It exists because the lab
hardware could only produce two of the three outcomes: the veth carried
2.6 Mpps without dropping a packet, so a real knee never appeared, and see the
next section for why `tc` cannot manufacture one. The modelled path covers the
knee case, the knee-below-a-generator-ceiling case, the nothing-to-find case,
and the effect of `--tolerance`.

## tc cannot impair this traffic

Worth knowing before you try to build a controlled-loss rig with `tc`: **neither
end of a teractl pair is reachable by it**, so a shaper between them does
nothing and every rate comes back lossless.

- On the sending side the generator sets `PACKET_QDISC_BYPASS`, which hands
  frames straight to the driver and skips the egress queueing discipline. A
  `tbf` on the generator's interface has no effect at all. Measured: a 100 Mbit
  shaper passed 376 Mbit/s with zero loss.
- On the receiving side the sink's socket is tapped earlier in the receive path
  than the ingress hook, so it sees frames an ingress policer would have
  dropped, and the loss never shows up in its counters.

To create a known bottleneck, put a real one in the path: a slower link, a
router under test, or a receiver that cannot keep up.

## Reading the result

```
NDR >= 3000000 pps: the top of the search range is lossless.
```
Nothing was found because nothing was there to find. Raise `--max`.

```
NDR = 1476562 pps (1.477 Mpps)
```
The path carried this rate with loss at or below the tolerance, on every trial.
The CSV holds each probe, including the lossy ones above the knee, which is
usually the more interesting half: how a path fails past its limit says more
than where the limit is.
