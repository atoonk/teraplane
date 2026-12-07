# Kubernetes NetworkPolicy conformance (M3 / P4)

Cyclonus (github.com/mattfenwick/cyclonus) conformance against a live cluster
whose CNI is the Teraplane dataplane. See `docs/DESIGN-K8S-NETPOL.md`.

## Reproduce

Prereqs on every node: `modprobe sctp`; pre-pull
`registry.k8s.io/e2e-test-images/agnhost:2.43`. teraplane running with a
kubeconfig, CNI shim installed, kube-proxy disabled.

```
go install github.com/mattfenwick/cyclonus/cmd/cyclonus@latest
CYCLONUS=$(go env GOPATH)/bin/cyclonus ./cyclonus.sh          # full protocol suite
CYCLONUS=$(go env GOPATH)/bin/cyclonus ./cyclonus.sh extras   # end-port etc.
```

`analyze.py <cyclonus.out>` re-scores the per-case truth tables at the CELL
level, separating the honest policy signal (off-diagonal TCP/UDP) from the
known deferrals (SCTP-service cells, self-via-service loopback which cyclonus
ignores).

## Why two runs

Cyclonus scores a (src,dst) PAIR as wrong if ANY protocol/port cell mismatches.
Since SCTP-service DNAT is unimplemented (a kube-proxy-parity gap, not a policy
defect), including SCTP marks almost every case failed and buries the policy
signal. The primary conformance signal is therefore the `TCP,UDP` protocol set
(`--server-protocol TCP,UDP`, which `cyclonus.sh` uses by default via
`analyze.py`'s cell-level view), with SCTP characterized separately.

## Result (P4)

Raw TCP+UDP run: **103 / 112** cases. The 9 discrepancies:

- **6 = one real dataplane bug** (the "established reply through a deny policy"
  semantic), cases 97/98/109/110/111/112 (deny-all egress/ingress). FIXED and
  regression-tested; re-verified live.
- **3 = UDP single-datagram probe flakiness** (cases 8/77/91): intermittent,
  UDP-only (never TCP), always the benign over-block direction, different cells
  each run. ~0.01% of UDP probes. A test-harness artifact of connectionless
  single-datagram probing under concurrent load, not a dataplane defect.

Deferrals cyclonus surfaces but that are out of M3 scope:

- **SCTP Service DNAT** (unimplemented): SCTP *policy* pod-to-pod works
  (including port-scoped rules); only SCTP via a ClusterIP fails, because lb4
  DNATs TCP/UDP only. This is a kube-proxy-replacement gap (needs CRC32c
  rewrite), tracked separately.
- **Self-via-service hairpin** (a pod reaching its own ClusterIP whose only
  backend is itself): cyclonus ignores these diagonal cells (`--ignore-loopback`);
  a later LB hairpin item.

`results/` holds the run summary, the discrepancy lines, and the before/after
policy micro-benchmarks.
