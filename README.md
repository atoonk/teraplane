# Teraplane

Teraplane is a software router for Linux, written in Go. It reads packets from NIC
queues in userspace, forwards them in batches through a graph of processing nodes,
and is operated like a router: a Junos-style configuration file, `commit` and
`rollback`, a CLI (`teractl`) and a REST API.

<a href="https://www.youtube.com/watch?v=e7U1ACGjD9k"><img src="https://img.youtube.com/vi/e7U1ACGjD9k/maxresdefault.jpg" width="640" alt="Video: Teraplane, a programmable data plane written in Go"></a>

Watch the introduction on [YouTube](https://www.youtube.com/watch?v=e7U1ACGjD9k).

It does IPv4 and IPv6 routing with VRFs and ECMP, BGP, stateful NAT and CGNAT,
ACLs and policers, bridging with IRB, VXLAN and EVPN, GRE, MPLS, WireGuard, and
flow export. Interfaces attach to NIC queues (AF_XDP, DPDK, AF_PACKET), to other
processes (memif), and to virtual machines (vhost-user).

Documentation: <https://teraplane.mintlify.app>

## Build

You need Linux (x86-64 or arm64) and Go 1.26.5 or newer. Ubuntu 24.04 is
recommended: Teraplane is developed and tested on it, and the package names
below are Ubuntu's. Its own Go package is too old, so take Go from
<https://go.dev/dl/>.

```bash
sudo apt install -y git make build-essential pkg-config libibverbs-dev \
    dpdk libdpdk-dev autoconf automake libtool
git clone https://github.com/atoonk/teraplane
cd teraplane
make
```

This writes `bin/teraplane` (the daemon), `bin/teractl` (the CLI) and
`bin/memif-peer` (a test helper), with every driver and application detection
built in. The packages are the C libraries behind `driver mlx5` and
`driver dpdk`, and the tools that compile nDPI, which the build fetches itself.
If one is missing, `make` stops and names it. `bin/teraplane -drivers` lists the
drivers a binary has.

Smaller builds leave pieces out, and need fewer packages:

| Command | Leaves out | Needs |
|---|---|---|
| `make` (the same as `make build-full`) | nothing | all of the packages above |
| `make build-drivers` | application detection | the packages above without `autoconf automake libtool` |
| `make build` | application detection, `driver mlx5`, `driver dpdk` | Go only; it is pure Go, with no cgo |

A binary without a piece refuses a configuration that asks for it and names
the build that has it. `driver dpdk` is amd64-only, so every build leaves it
out elsewhere. One piece can also be added to the pure-Go build on its own:
`make build MLX5=1`, `make build DPDK=1`, `make build NDPI=static` (or
`NDPI=shared`), and they combine.

Four dependencies are forks, pinned by the `replace` lines at the end of
`go.mod`. [third_party/SYNC-FORKS.md](third_party/SYNC-FORKS.md) says what
each one changes.

## Run

The daemon needs root, or `CAP_NET_ADMIN` and `CAP_NET_RAW`. This starts it on a
veth pair, so it touches no real interface:

```bash
sudo ip link add tp0 type veth peer name tp0-peer
sudo ip link set tp0 up
sudo ip link set tp0-peer up

sudo mkdir -p /etc/teraplane /run/teraplane /var/lib/teraplane
sudo tee /etc/teraplane/teraplane.conf >/dev/null <<'EOF'
system { hostname lab-router-1; }
interfaces {
    tp0 { driver afpacket; address 192.168.1.1/24; }
}
routing { table main { } }
EOF

sudo bin/teraplane -config /etc/teraplane/teraplane.conf -socket /run/teraplane/api.sock
```

In another terminal:

```bash
sudo bin/teractl status
sudo bin/teractl show interfaces
```

`examples/teraplane.conf.example` is a longer configuration with comments. The
[quickstart](https://teraplane.mintlify.app/quickstart) forwards the first packets.

## Layout

| Path | Contents |
|---|---|
| `cmd/teraplane` | The daemon. |
| `cmd/teractl` | The CLI. It talks to the daemon over the API socket. |
| `cmd/teraplane-cni` | A Kubernetes CNI plugin; `deploy/k8s` holds the node setup. |
| `api`, `client` | The REST API types and a Go client for them. |
| `internal/dataplane` | The forwarding graph: buffers, FIB, ACLs, NAT, tunnels, L2. |
| `internal/runner` | Worker threads and the ports they poll. |
| `internal/engine`, `internal/config` | Configuration parsing, validation, commit and rollback. |
| `internal/rib`, `internal/bgp` | The routing table and the BGP speaker. |
| `internal/server` | The API server. |
| `internal/afxdp`, `internal/afpacket`, `internal/pktio`, `internal/memif`, `internal/vhostuser` | Interface drivers. |
| `examples` | Small programs and sample configurations. |
| `synthetic-e2e-tests` | End-to-end labs that run the built daemon in network namespaces. |
| `rig-tests`, `benchmarks` | Tests and measurements on real NICs. |

## Test

```bash
make test         # unit tests, plus vet for the optional backends that are installed
make race         # the same tests under the race detector
make robustness   # malformed packets, hostile peers, churn under traffic
```

The end-to-end labs need root, and `synthetic-e2e-tests/README.md` lists the
tools they use:

```bash
cd synthetic-e2e-tests
sudo make                     # every lab
sudo make 03-nat-flavours     # one lab
```

## License

Teraplane is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
