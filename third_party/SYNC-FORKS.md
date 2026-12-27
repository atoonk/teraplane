# Forks and pinned dependencies

Teraplane builds from published modules only. Four `replace` lines in `go.mod`
point at forks. Each fork keeps its upstream `module` line, so no import path
changes.

| replaced module | fork, branch | fork HEAD | upstream base | where the changes are recorded |
| --- | --- | --- | --- | --- |
| `tailscale.com` | github.com/atoonk/teraplane-tailscale, `teraplane` | `a9f4b6651` | `cd34d441b` (v1.103.0-pre) | `tailscale-patches/` (11 patches) and the fork's `FORK.md` |
| `github.com/tailscale/wireguard-go` (the Tailscale driver's WireGuard) | github.com/atoonk/teraplane-wireguard-go, `main` | `1c2908d` | tailscale/wireguard-go `2e01ba5b00f0` | `wireguard-go-patches/` (5 patches) |
| `golang.zx2c4.com/wireguard` (static WireGuard) | github.com/atoonk/wireguard-go, `packetio` | `8a29059` | zx2c4 wireguard-go `ecfc5a8d5446` | `docs/CHANGES-TO-WIREGUARD-GO.md` in github.com/atoonk/packetio-wireguard |
| `github.com/osrg/gobgp/v3` | github.com/atoonk/teraplane-gobgp, `teraplane` | `bb0db7dfd` | GoBGP v3.37.0 (`9bc8e113`) | the fork's commits on top of the upstream tag |

`go.mod` holds the exact pins. `github.com/atoonk/packetio` and
`github.com/atoonk/go-afxdp` are not forks; they are ordinary requirements at
a released version.

## What each fork changes

**tailscale.com.** Plumbing only, no protocol or crypto change: an outer-UDP
transport hook, one receive goroutine per transport shard, a hook that
exposes the WireGuard keypair lifecycle, a DERP bulk shed, and a fix for
closing a server whose start failed. `tailscale-patches/README.md` describes
each patch.

**teraplane-wireguard-go.** The security-relevant fork: it shares transport
keypairs with Teraplane's inline fast path, serializes the replay check
between the two paths, and marks a keypair shared before the index table
publishes it.

**atoonk/wireguard-go, branch `packetio`.** Upstream plus four fast-path
patches, the same fork `github.com/atoonk/packetio-wireguard` builds on. It is
consumed unmodified; the patches and their security arguments are documented
and reproducible in that repository (`make check-patches` there). Teraplane
keeps no patch record of its own for it.

**teraplane-gobgp.** Teraplane embeds GoBGP, one speaker per routing table,
and runs BGP sessions over its own userspace TCP stack. The fork is upstream
v3.37.0 plus the commits on its `teraplane` branch; each message says what it
changes. In short:

- Transport hooks (`server.HostListen`, `server.HostDial`,
  `SetListenAddresses`), so the listener and the dialer use the caller's
  stack in place of kernel sockets. A connection from `HostListen` has no
  remote address once it is closed, so an accepted connection that is already
  closed is dropped before a neighbor is looked up for it.
- `server.SoftResetOutWithdrawsFiltered`, default off, set by
  `internal/bgp.UseHostStack`. Upstream, a soft reset out re-runs the export
  policy and stops sending what no longer passes, without withdrawing it.
  Tightening an export filter then leaves the peer holding a prefix the
  operator has just forbidden until the session bounces. With the switch on,
  the paths the policy now rejects are withdrawn. Paths that were never
  eligible for the peer (split horizon, AS-path loop, iBGP non-reflection,
  VRF mismatch) are not: withdrawing those would tell a peer about prefixes
  its filter exists to hide, and would send a full-table peer its own table
  back.
- `server.SuppressNeverSentWithdrawals`, default off: a withdrawal goes only
  to a peer whose export policy would have passed the route.
- Fixes that are always on: bounds checks in the MP_REACH_NLRI and FlowSpec
  decoders, the message header validated before the body is read, a
  NOTIFICATION for an unknown message type or an OPEN on an established
  session, treat-as-withdraw for an attribute that overruns the attribute
  field (RFC 7606), and a route too long for one 4096-byte message filtered
  like a policy reject.
- The connections of a deleted peer are closed whatever state it was in, and
  a delete as the hold timer expires does not wait for the receiver.
- `table.SelectionOptions` and `table.UseMultiplePaths` held in atomics.
  They are plain package globals upstream, which is safe with one server per
  process; with one speaker per routing table they are a data race.

## The patch record

`wireguard-go-patches/` and `tailscale-patches/` hold each fork as
`git format-patch` files, so the fork can be rebuilt without the fork
repository:

- `tailscale-patches/`: 11 patches on upstream tailscale commit `cd34d441b`.
- `wireguard-go-patches/`: 5 patches on `d9d4a79`, the fork's first commit,
  which is upstream tailscale/wireguard-go at `2e01ba5b00f0` unchanged.

The record must be re-exported after every fork commit. An out-of-date record
silently rebuilds an older fork. That happened once: the stale record
reconstructed the wireguard-go fork without its replay and nonce fixes.

By hand:

```bash
cd <fork> && git format-patch -o <this repo>/third_party/<fork>-patches <base>..HEAD
# round trip: apply the series onto the base in a scratch clone, then
git rev-parse HEAD^{tree}   # must equal the fork HEAD's tree hash
```

## The make targets

These targets are for maintainers. They read local clones of the two patched
forks, expected next to this checkout as `../wireguard-go` and `../tailscale`
(set `FORK_ROOT` to look elsewhere), each with a remote named `fork` pointing
at the GitHub repository in the table. Building Teraplane needs none of this.

- `make check-modules` is read-only and answers two questions on separate
  lines. **Patch record:** does the newest recorded patch name the fork's
  HEAD? A mismatch is a defect and sets the exit status. A missing clone is
  reported as unverified and fails; it is never called consistent.
  **Release portability:** does every replace name a published module? A
  local path is listed and must be cleared before a release.
- `make check-modules-rebuild` is the strong form: it applies each series to
  its base in a scratch clone and compares tree hashes with the fork HEAD.
- `make update-modules` re-pins each patched fork to its pushed branch head
  and re-exports the patch series in the same step, so the two cannot drift.
  It also moves go-afxdp to its latest release. It pushes nothing: a fork
  commit has to be pushed first. The gobgp pin is moved by hand
  (`go mod edit -replace`, see below).

A dependency bump can change performance, not only behaviour: go-afxdp
v0.6.0's NAPI auto-tuning cut receive syscalls about 14x on a 100G rig.
Re-run the benchmarks after taking one, before trusting a published number.

## Syncing a fork forward

1. Rebase the fork branch onto the new upstream tag. Never merge.
2. Run the fork's own tests (`go test ./device/ ./replay/ -race` for
   wireguard-go, `go test ./wgengine/magicsock/` for tailscale,
   `go test ./pkg/server/ ./pkg/packet/bgp/ ./internal/pkg/table/` for gobgp).
3. Push, then move the pin here: `make update-modules` for the patched forks,
   `go mod edit -replace` and `go mod tidy` for gobgp. Build and test this
   repository.
4. Re-export and round-trip the patch record (`make check-modules-rebuild`).
5. Re-run the benchmarks before trusting a performance number.

## Gotchas

- `sum.golang.org` returns 500 for commits pushed within the last few
  minutes. Use `GOPRIVATE=github.com/atoonk/*` for the first fetch.
- The Go module proxy caches branch resolution: `@main` or `@teraplane` can
  return a stale commit shortly after a push. Pin by explicit commit:
  `go list -m github.com/atoonk/teraplane-gobgp/v3@<sha>` prints the version
  to give `go mod edit -replace`.
- gobgp is a `/v3` module, so the replacement path carries the suffix:
  `github.com/atoonk/teraplane-gobgp/v3`. The fork has no tags, which makes
  the version `v3.0.0-<commit time>-<sha12>`.
- To work on a fork locally, point its replace at the clone
  (`go mod edit -replace tailscale.com=../tailscale`) and switch it back
  before committing. `make check-modules` reports a local path.
