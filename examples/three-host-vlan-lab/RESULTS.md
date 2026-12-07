# Three-host VLAN lab results — 2026-08-23

## Outcome

Successful. Teraplane routed tagged traffic between VLANs 2131 and 2154, applied
stateful masquerade, and enforced the ACL policy. In the original stock
WireBlast runs, every packet counted by WireBlast was also counted at both
Teraplane VLAN interfaces and at the receiver.

The router used four AF_XDP queues pinned to logical CPUs 2, 3, 4, and 5. Those
logical CPUs are four different physical cores on this host.

## Functional checks

- Plain routing: five ICMP requests in each direction, zero loss.
- Low-rate counter check: WireBlast sent and received 9 tagged 68-byte frames;
  both Teraplane VLAN counter deltas were exactly 9 packets and 576 bytes. AF_XDP
  counters omit the four-byte FCS that WireBlast includes in its 68-byte size.
- NAT: the receiver capture saw VLAN 2154 echo requests sourced from
  `198.18.154.1`; five inside-originated requests and replies succeeded.
- Outside initiation: three receiver-to-sender ICMP requests were denied.
- ACL negative test: WireBlast sent 9 UDP/9001 frames, the receiver captured 0,
  Teraplane's ACL-deny counter increased by 9, egress stayed unchanged, and the
  NAT rule counter stayed unchanged.

Ingress ACL evaluation occurs before reverse NAT. A policy containing only
`state established` therefore rejected translated replies because it saw the
external PAT identifier. The applied policy admits reply protocols only when
their destination is the NAT external IP; the NAT session lookup remains the
stateful gate and rejects packets without a mapping.

## Performance and counter reconciliation

All runs used tagged 68-byte UDP frames. WireBlast's L1 rate includes the FCS,
preamble/SFD, and inter-frame gap. Teraplane byte counters see 64 bytes per frame
because the NIC strips the FCS.

| Configuration | WireBlast TX/RX | Achieved rate | Teraplane VLAN 2131 RX delta | Teraplane VLAN 2154 TX delta | Observed path loss |
| --- | ---: | ---: | ---: | ---: | ---: |
| Routing, 1 queue/core | 27.34 M / 27.34 M | 2.73 Mpps, 1.92 Gb/s L1 | 27,338,232 | 27,338,232 | 0 |
| Routing, 4 queues/cores | 86.13 M / 86.13 M | 8.61 Mpps, 6.06 Gb/s L1 | 86,132,678 | 86,132,678 | 0 |
| NAT + ACL, 4 queues/cores | 84.77 M / 84.77 M | 8.47 Mpps, 5.96 Gb/s L1 | 84,768,064 | 84,768,064 | 0 |

The four-worker routed trial spread almost perfectly evenly: approximately
21.53 million packets per worker. NAT plus ACL was about 1.6% below the routed
rate in this generator-limited test. The requested rate was 14 Mpps, but the
sender achieved 8.61 Mpps routed and 8.47 Mpps with NAT, so these figures are a
verified throughput floor rather than an NDR ceiling for Teraplane.

The XSK `fill-empty` diagnostic increments while idle and while every generated
packet is independently accounted for at the receiver and both Teraplane VLANs.
It should not be interpreted as observed forwarding loss in these runs; its
presentation as `rxKernelDrops` warrants a separate accounting investigation.

## WireBlast 14 Mpps investigation

The 8.5 Mpps ceiling was in WireBlast's TX retry policy, not in queue selection,
copy mode, ring geometry, the `go-afxdp` version, or Teraplane. Every tested
WireBlast binary reported `zero-copy, native XDP, driver ixgbe` from the live
AF_XDP socket. Four sender queues were active and RSS spread the received flows
over all four Teraplane queues.

| WireBlast build | `go-afxdp` | Steady TX rate |
| --- | --- | ---: |
| v0.2.1 | v0.6.x | about 8.60 Mpps |
| v0.3.0 (`067cf6b`) | v0.7.x | about 8.53 Mpps |
| v0.4.1 (`6c9d2d1`) | v0.9.x | about 8.61 Mpps |
| v0.4.2 (`ffb8d9b`) | v0.9.x | 13.41-13.42 Mpps |

The behavior is present in WireBlast's first public revision. When `SendFunc`
returned zero because the TX ring was temporarily full, each worker slept for
50 microseconds. On these hosts, that timer commonly resumed hundreds of
microseconds later. Instrumentation saw only about 1,100 zero-send events per
queue per second, but the accumulated oversleep reduced four-queue output by
roughly 5 Mpps. The repository's simpler AF_XDP sender reached 13.59 Mpps, and
ablations showed that WireBlast's ring geometry and `XDP_USE_NEED_WAKEUP` were
not responsible.

The v0.4.1-era candidate patch in `wireblast-adaptive-tx-backoff.patch` starts a stall
timestamp only on the first consecutive zero-send and uses `runtime.Gosched()`
for the first millisecond. Only a queue that remains stalled for 1 ms enters a
cancellable 250-microsecond timer backoff. A successful batch merely clears the
stall marker; it does not read the clock. This keeps both normal successful TX
and transient ring pressure off the coarse timer path without spinning forever
during a real stall.

With that patch, WireBlast held 13.41-13.42 Mpps (9.44-9.45 Gbit/s L1) with four
queues. A forced `eno2` link-down test reduced the process to 0-2% CPU in four
one-second samples, rather than busy-spinning, and the interface was restored
afterward. The unmodified v0.4.1 test suite also passes with the patch applied.

Upstream v0.4.2 now contains the equivalent adaptive TX-stall implementation;
the official v0.4.2 archive was downloaded and validated on the sender. It
reported `wireblast 0.4.2`, native zero-copy startup, and the same 13.41-13.42
Mpps result. New runs should use that release rather than the local historical
patch file.

### High-rate counter reconciliation

A three-second counter-bracketed run separated offered load, NIC admission, and
Teraplane forwarding:

| Counter | Delta | Rate / meaning |
| --- | ---: | --- |
| Router NIC `rx_pkts_nic` | 40,246,369 | 13.416 Mpps arrived at the port |
| Router NIC `rx_no_dma_resources` | 429,333 | 1.067% dropped before AF_XDP |
| Teraplane `eno2.2131` RX | 39,817,027 | 13.272 Mpps admitted |
| Teraplane `eno2.2154` TX | 39,817,027 | every admitted VLAN packet forwarded |

The hardware RX byte delta was 2,736,753,344 bytes, corresponding to about
40.246 million 68-byte frames and agreeing with WireBlast's displayed 40.25
million TX total. Nine background frames appeared in both the hardware and
physical-interface counters; after excluding them, the NIC's
`rx_no_dma_resources` delta exactly accounts for the gap between hardware
arrival and Teraplane's physical-interface RX counter. There was no Teraplane
worker-drop increase.

In a separate synchronized five-second run with WireBlast receive mode active,
Teraplane counted 66,362,904 packets on VLAN 2131 RX and exactly 66,362,904 on
VLAN 2154 TX. The WireBlast receiver displayed 66.36 million. Thus the adaptive
patch exposes a new approximately 13.27 Mpps router-ingress/NIC-descriptor
ceiling, while Teraplane's forwarding graph remains lossless for every packet
the AF_XDP queues admit.

## Host-originated xdpudp TX lab

The same three-host VLAN setup was used with `tsswarm load -plain`, which calls
Teraplane's `internal/xdpudp.QueueUDPBatch` directly. This is distinct from the
router forwarding TX path: xdpudp promises backpressure, while the forwarding
path drops an egress tail rather than blocking an RX worker.

| xdpudp sender | Datagrams | `TxStalls` | Aggregate rate | End-of-run CPU sample |
| --- | ---: | ---: | ---: | ---: |
| Existing `Gosched` loop, 10s | 90,601,568 | 63,961,495 | 8.263 Gbit/s | 44.7% |
| Adaptive 1ms/250us loop, 10s | 90,590,432 | 46,076,806 | 8.262 Gbit/s | 34.8% |

`TxStalls` is a zero-send retry counter, not a packet-loss counter; the lower
adaptive value means it polls less aggressively while the ring is full. In a
separate five-second adaptive run, the sender submitted 45,305,024 datagrams;
Teraplane counted 45,299,264 on VLAN 2131 RX and exactly 45,299,264 on VLAN
2154 TX, with only 10 additional worker drops. The comparable baseline run had
approximately 12.6 thousand TX-tail drops over ten seconds.

This reproduces the full-ring condition on the 10G hosts. It is not exclusively
a 100G phenomenon; 100G will make the CPU and retry-frequency consequences more
important. The adaptive policy is therefore appropriate for xdpudp's
backpressure path, but should not be copied into the forwarding path where
blocking would turn egress congestion into RX-worker starvation.
