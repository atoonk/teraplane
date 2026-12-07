# Load-balancer demo

An end-to-end demo of the Teraplane L4 load balancer against a handful of
**real, unmodified nginx instances**. It shows the three things that make a
Maglev-style balancer worth having:

- **Even distribution** of client flows across the backends.
- **Sticky connections**: adding a backend moves *no* existing flow (the
  per-worker flow cache pins them), and new flows immediately use the new backend.
- **Minimal disruption**: removing a backend only rehashes *that* backend's flows;
  every other flow stays where it was.

## What it builds

```
  client-ns 10.1.0.10 ─┐
                       │ veth
         teraplane  lbfe 10.1.0.1/24   [DNAT for VIP 198.51.100.100:80]
         teraplane  lbbe 10.2.0.1/24 ── veth ── bridge ── origin-1..5 (nginx, 10.2.0.11..15)
```

Five nginx containers each serve their own name (`origin-1` … `origin-5`). The
balancer runs in **DNAT mode**, so the nginx instances need no special config (no
VIP on loopback, no tunnels). Backends are programmed over the management API
(memory-only, no datapath restart), which is what lets a backend be added or
removed without disturbing the flow cache.

The `lbtester` helper sends each request from a **fixed client source port**, so a
5-tuple maps to one backend deterministically. Re-running with the same base port
after a backend change lets the demo compare, flow by flow, how many moved.

## Run it

```bash
sudo ./run.sh          # needs root, docker, and Go
REQS=500 sudo ./run.sh # more flows per round
```

It requires root (it creates network namespaces and veths), Docker (the nginx
backends), and a Go toolchain (it builds `teraplane` and `lbtester`). Everything is
torn down on exit.

## What you should see

Four backends, 200 flows, roughly a quarter each. Add `origin-5`: the same 200
flows do not move at all, while a fresh batch of flows spreads across all five.
Remove one backend: only its ~1/N of flows migrate, redistributed over the
survivors; the rest are untouched.

See the how-to guide "Load balancing with Teraplane" in the docs for the full
walk-through and the annotated output.
