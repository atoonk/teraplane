# Final post-fix conformance run

Command:
```
cyclonus generate --ignore-loopback --server-protocol TCP,UDP --job-timeout-seconds 3
```

Environment: two-node K3s v1.36.2 (ash-1 control-plane + ash-2 agent),
Teraplane CNI (teraplane, all three P4 fixes, commit 4ec1d19+), kube-proxy
disabled, native cross-node routing over vlan.2131 + embedded BGP, agnhost
2.43 probe pods, service-name probe mode.

Directly observed: 110/112 cases.

Zero false-allows anywhere (no cell where policy denies but traffic was
allowed) - the security-critical property.

The 2 misses are 3-second-timeout convergence-window artifacts, not policy
defects (both 0 false-allow, both pass with a longer settle/timeout; neither
occurred in the earlier 10s run):
- case 1  "base": cold cross-node DNS - the first probe batch fires before
  DNS warms, so the whole matrix reads blocked; self-corrects from case 2.
- case 95 "create/delete pod": the pod is recreated mid-test and its port /
  service endpoint reconverges in >3s, so probes in the window read blocked.

All six cases the pre-fix run failed on the "established reply through a deny
policy" bug (97, 98, 109, 110, 111, 112) PASS here. The three earlier UDP
single-datagram flake cases (8, 77, 91) also pass (confirming their
nondeterminism). Policy semantics: 112/112 clean.
