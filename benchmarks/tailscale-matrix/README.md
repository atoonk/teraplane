# The subnet-router matrix rig

The scripts behind the baseline / stock-tailscaled / Teraplane comparison:
three arms, both directions, bits AND packets per second. Written for the two
sao 100G boxes (EPYC 9275F, mlx5, VLAN 2043) and driven from a third machine
over ssh. Each script takes the two boxes from the environment: `SAO1` and
`SAO2` are their management addresses, and `SSHPASS`, if set, is the ssh
password (without it ssh uses your keys).

| script | job |
| --- | --- |
| `teraplane-up.sh` | control plane + teraplane gateway (afpacket on a macvlan, `transport dataplane`, NAT) |
| `stock-up.sh` | the same slot filled by stock tailscaled v1.103 (kernel TUN, ip_forward, its SNAT, tailscale's recommended GRO tuning) |
| `matrix-run.sh` | ONE cell: arm x proto x direction x size x N. Runs tsswarm, reads every counter, prints one row |
| `matrix-teraplane.sh`, `matrix-stock.sh` | the row lists |
| `sao-sweep.sh` | client-count sweep with mid-run gateway pps sampling |
| `baseline-pps.sh` | the no-tunnel rows: wire, kernel-routed, teraplane-routed, via teractl traffic gen/sink |

The client fleet and both sinks are `cmd/tsswarm`; the pps rows are its
`-udp -size N` mode and the reverse direction is `serve -push` + `load
-download`.

## The gotchas this rig collected, in the order they cost time

Every one of these fails silently: nothing errors, traffic just stops.

- **ssh to the boxes needs `StrictHostKeyChecking=accept-new`.** Modern OpenSSH
  refuses password auth outright over an untrusted host key, and these IPs may
  carry stale known_hosts entries from a previous provisioning.
- **Probe the fabric MTU with the NIC raised first.** These NICs accept 9000;
  the fabric silently forwards nothing above 1500. Set 1500 everywhere or large
  control-plane responses black-hole while small requests work (a node then
  registers and hangs forever waiting for its netmap).
- **A downed router is not a deregistered router.** `tailscale down` leaves the
  node and its approved route in the control state, and clients keep routing
  into the corpse: 100% loss, zero packets at the live gateway. Restart
  localcontrol when swapping arms; both up-scripts do.
- **The control plane cannot live on the macvlan parent** (a macvlan child
  cannot reach its parent), and **never probe testcontrol with a bare `GET /`**
  (it panics on unhandled paths).
- **Compare arms under identical NIC settings.** `rx-udp-gro-forwarding` is
  tailscale's documented tuning and it moves stock's TCP number by 2x; a matrix
  where only one arm has it is fiction. It also breaks the /proc/net/dev pps
  column for whatever runs through the kernel (GRO coalesces before counting).
- **The Teraplane baseline rows need the daemon running**, and the guard must check
  the daemon, not the macvlan device: blasting a dead tap reports a very
  convincing zero.
