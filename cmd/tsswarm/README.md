# tsswarm

Many real tailnet clients in one process, so a subnet router can be measured
against a fleet without a machine per client.

Each node is a userspace `tsnet` server: real keys, a real handshake, a real
WireGuard peer as far as the router is concerned. No root, no TUN, no internet,
because the intended control plane is the lab one
(`test/tailscale/localcontrol`).

## Why

The interesting question about a gateway is not how fast one flow goes. It is
whether twenty clients each keep their rate or split a fixed pool. Earlier
rounds saw exactly that split with stock tailscaled (about 2 Gbit/s total no
matter how many clients asked for it) while Teraplane held its per-client rate,
but only ever with four or eight clients, hand-built. This makes twenty cheap.

## Use

Behind the router, a sink that accepts TCP and counts:

```bash
tsswarm serve -listen :9001
```

The fleet, on a client box:

```bash
tsswarm load -control http://192.168.0.11:9911 -n 20 \
             -target 10.77.0.10:9001 -duration 30s
```

```
node           tailnet addr         Gbit/s
swarm-0        100.64.0.5            1.812
swarm-1        100.64.0.6            1.794
...
aggregate 35.910 Gbit/s across 20 nodes
per node  slowest 1.771  median 1.802  fastest 1.831  (spread 1.03x)
```

The **spread** is the number to read. A gateway that multiplies keeps every
client near the same rate (spread near 1). A gateway that does not shows a wide
gap while the aggregate stays flat no matter how many clients you add.

| Flag | Meaning |
| --- | --- |
| `-control` | Control plane URL. `bin/localcontrol` prints one; use its `-host` so other machines can reach it. |
| `-n` | Nodes to bring up. |
| `-prefix` | Hostname prefix. Nodes are `<prefix>-0`, `<prefix>-1` and so on. |
| `-target` | `host:port` behind the subnet router, where `tsswarm serve` is listening. |
| `-duration` | How long to stream once every node is up. |
| `-idle` | Bring the nodes up and hold them, sending nothing. For measuring what N peers cost a router at rest. |
| `-up-concurrency` | Nodes to bring up at once. Handshakes are not free. |
| `-json` | Machine-readable results. |

## Notes

- **Every node must come up or the run aborts.** Quietly running 17 of 20
  clients would turn a fairness result into a fiction.
- **Nodes are ephemeral** and get a fresh state directory each run, so the
  control plane sees new nodes every time. Give each concurrent swarm its own
  `-prefix`: the lab control plane's route approval matches on hostname and
  takes the first match.
- **Not iperf3, deliberately.** This campaign has twice been misled by iperf3,
  once by a proxy silently terminating the connection it was supposed to
  forward, and once by socket buffer sizing. A sink that only counts bytes has
  much less to be misled by.
- Connections are dialled before the clock starts, so a slow first handshake is
  not charged to a node as low throughput.
