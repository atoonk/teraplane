#!/usr/bin/env bash
# NetworkPolicy conformance via cyclonus (docs/DESIGN-K8S-NETPOL.md P4).
# Runs the generated conformance suite against a LIVE cluster whose CNI is
# the Teraplane dataplane (both nodes running teraplane -kubeconfig, the CNI shim
# installed, kube-proxy disabled).
#
# Usage:
#   ./cyclonus.sh              # the standard baseline suite
#   ./cyclonus.sh extras       # tags the baseline excludes but we support
#
# Prereqs on EVERY node:
#   modprobe sctp                                   # agnhost SCTP servers
#   k3s ctr images pull registry.k8s.io/e2e-test-images/agnhost:2.43
#
# Flags rationale:
#   --ignore-loopback   pod self-traffic never transits a routed dataplane
#                       (it loops inside the pod's own netns), so loopback
#                       matrix cells are not a CNI property. Standard for
#                       routed CNIs.
#   IPv4 single-stack   the CNI is v4-only today (documented deferral).
set -euo pipefail

CYCLONUS="${CYCLONUS:-cyclonus}" # go install github.com/mattfenwick/cyclonus/cmd/cyclonus@latest
export KUBECONFIG="${KUBECONFIG:-/etc/rancher/k3s/k3s.yaml}"
OUT="${OUT:-./cyclonus-results}"
mkdir -p "$OUT"

case "${1:-default}" in
default)
	# the standard baseline (cyclonus's own default exclude set applies:
	# multi-peer, upstream-e2e, example, end-port, namespaces-by-default-label)
	"$CYCLONUS" generate \
		--ignore-loopback \
		--junit-results-file "$OUT/default.xml" \
		2>&1 | tee "$OUT/default.out"
	;;
extras)
	# tags excluded from the baseline that this implementation SUPPORTS:
	# endPort ranges, the kubernetes.io/metadata.name default namespace label,
	# and multiple peers per rule. Run as a second pass.
	"$CYCLONUS" generate \
		--ignore-loopback \
		--include end-port,namespaces-by-default-label,multi-peer \
		--exclude example,upstream-e2e \
		--junit-results-file "$OUT/extras.xml" \
		2>&1 | tee "$OUT/extras.out"
	;;
*)
	echo "usage: $0 [default|extras]" >&2
	exit 2
	;;
esac
