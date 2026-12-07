#!/usr/bin/env bash
# run.sh — run the vhost-user real-QEMU integration test against the image baked
# by setup.sh. Run setup.sh first.
set -euo pipefail
cd "$(dirname "$0")"

export TERAPLANE_QEMU_TEST=1
export TERAPLANE_GUEST_IMAGE="$(pwd)/prepared.img"
export TERAPLANE_SSH_KEY="$(pwd)/id_ed25519"

: "${TERAPLANE_RUN:=QEMU}"   # override to run a single test, e.g. TERAPLANE_RUN=SingleQueue

cd ../..
exec go test -tags qemu_integration -run "$TERAPLANE_RUN" -timeout 25m -v ./cmd/teraplane/
