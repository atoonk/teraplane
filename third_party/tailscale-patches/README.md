# Tailscale fork patches

Teraplane's Tailscale integration is a small patch series to upstream
tailscale.com. The series lives here as format-patch files, together with the
fork's FORK.md (patch 0003), so the fork can be rebuilt from a clean upstream
checkout without the fork repository. FORK.md is the document to hand anyone
asking why these changes exist.

Base: upstream commit cd34d441b (v1.103.0-pre). The fork is hosted at
github.com/atoonk/teraplane-tailscale (branch teraplane = upstream base +
these patches), and go.mod pins it there; see ../SYNC-FORKS.md.

To rebuild the fork:

    git clone https://github.com/tailscale/tailscale
    cd tailscale && git checkout cd34d441b
    git am /path/to/teraplane/third_party/tailscale-patches/*.patch

The result must be byte-identical to the pushed branch; verify with
`git rev-parse HEAD^{tree}` against the fork's HEAD tree. This record is
re-exported from the fork after every fork commit: an out-of-date record
silently rebuilds an older fork.

The series:

- **0001 PacketListener**: optional outer-UDP transport hook on tsnet.Server
  and wgengine.Config, mapped onto the upstream test hook
  magicsock.Options.TestOnlyPacketListener. The fragile half: an upstream
  rename of that hook breaks the rebase (loudly, which is intended). The
  long-term fix is an upstream conversation about a supported field; the
  precedent is tsnet.Server.Tun, the same class of integration seam.
- **0002 batching honor**: TryUpgradeToConn returns a conn that already
  implements batching.Conn instead of forcing single-datagram i/o. Candidate
  for an upstream PR on its own: 5 lines, general benefit.
- **0003 FORK.md**: the fork's own rationale document.
- **0004 receive shards**: one receive goroutine per transport shard when the
  conn reports RxShards() > 1 (kernel sockets report 1, keeping upstream
  behaviour). Removes the single-goroutine receive ceiling.
- **0005 SetWGKeypairFunc**: plumbing that exposes wireguard-go's transport
  keypair lifecycle to the embedder, the seam an external inline-decrypt fast
  path needs. Safety obligations live in the wireguard-go fork.
- **0006 shard exit logging + wireguard-go bump**: restores the exit-error log
  that non-zero shards lost by not carrying a health item, and pins the
  wireguard-go fork at the version with the keypair-sharing ordering fix.
- **0007 DERP bulk shed**: when the relay channel is full, WireGuard transport
  messages are dropped before they are cloned. They would be dropped anyway,
  and at dataplane rates the doomed clones stall the send loops that recover
  the direct path. Handshakes and cookie replies always get through.
  TS_DEBUG_DERP_KEEP_BULK=1 restores upstream behaviour.
- **0008 FORK.md**: adds the DERP shed to the fork's rationale document.
- **0009 wireguard-go pin**: moves the fork's go.mod to teraplane-wireguard-go
  1c2908d8e013.
- **0010 tsnet close**: closing a server whose start failed no longer panics.
- **0011 FORK.md**: the fork note's measured figures now match the published
  ones, and it lists the tsnet close fix. No code change.

Upgrade discipline: rebase (never merge) onto each upstream release the
integration should track; re-export these patch files afterward and re-run the
round-trip check.
