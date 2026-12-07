#!/usr/bin/env bash
# Run the local (testcontrol-based) tailscale e2e suite: no internet, no auth
# key, root required. Everything runs in-process against a local control server.
#
#   sudo test/tailscale/run-e2e.sh          # the full suite (~10-15 min)
#   sudo test/tailscale/run-e2e.sh smoke    # the registration+forwarding smoke (~1 min)
#   sudo test/tailscale/run-e2e.sh <regex>  # a -run filter
set -e
cd "$(dirname "$0")/../.."
[ "$(id -u)" = 0 ] || { echo "needs root (network namespaces)"; exit 1; }
case "${1:-all}" in
  all)   RUN='.' ; TIMEOUT=45m ;;
  smoke) RUN='TestTailscaleSubnetRouterE2E' ; TIMEOUT=10m ;;
  *)     RUN="$1" ; TIMEOUT=45m ;;
esac
exec env TERAPLANE_TAILSCALE_TEST=1 go test -tags tailscale_integration \
  -run "$RUN" -timeout "$TIMEOUT" -count=1 -v ./cmd/teraplane/
