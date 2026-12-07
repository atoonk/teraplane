#!/usr/bin/env bash
# setup.sh — provision a QEMU-capable host and bake a test-ready guest image for
# the vhost-user real-QEMU integration test (cmd/teraplane/qemu_integration_test.go).
#
# Idempotent: re-running skips work already done. Produces, in this directory:
#   - id_ed25519 / id_ed25519.pub  : SSH key the guest trusts
#   - prepared.img                 : Ubuntu cloud image with the key + ethtool/ncat
#   - seed.iso                     : cloud-init seed used only during baking
# Then prints the env vars to run the test.
#
# Usage:  sudo ./setup.sh   &&   ./run.sh
set -euo pipefail
cd "$(dirname "$0")"

IMG_URL="https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img"
PREP_PORT=5599

echo "== dependencies =="
if ! command -v qemu-system-x86_64 >/dev/null || ! command -v cloud-localds >/dev/null; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils
fi
[ -e /dev/kvm ] || { echo "FATAL: /dev/kvm not present (need KVM)"; exit 1; }

echo "== base image =="
[ -f base.img ] || curl -sSL -o base.img "$IMG_URL"

echo "== ssh key =="
[ -f id_ed25519 ] || ssh-keygen -t ed25519 -N '' -f id_ed25519 -C teraplane-qemu-test >/dev/null
PUBKEY=$(cat id_ed25519.pub)

if [ ! -f prepared.img ] || [ ! -f .baked ]; then
  echo "== cloud-init seed =="
  cat > user-data <<EOF
#cloud-config
package_update: true
packages: [ethtool, ncat, iperf3]
runcmd:
  - mkdir -p /root/.ssh
  - echo '${PUBKEY}' > /root/.ssh/authorized_keys
  - chmod 700 /root/.ssh
  - chmod 600 /root/.ssh/authorized_keys
  - sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
  - systemctl restart ssh
  - touch /etc/cloud/cloud-init.disabled
EOF
  printf 'instance-id: teraplane-prep\nlocal-hostname: teraplane-guest\n' > meta-data
  cloud-localds seed.iso user-data meta-data

  echo "== prepared overlay =="
  qemu-img create -f qcow2 -F qcow2 -b base.img prepared.img 5G >/dev/null

  echo "== baking (first boot: apt install + key inject) — up to 5 min =="
  qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 1024 -smp 2 \
    -drive file=prepared.img,if=virtio -drive file=seed.iso,if=virtio,format=raw \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${PREP_PORT}-:22" -device virtio-net-pci,netdev=n0 \
    -nographic -serial file:bake.log -monitor none & BAKE_PID=$!

  ssh_prep() { ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
      -o ConnectTimeout=5 -o LogLevel=ERROR -i id_ed25519 -p "$PREP_PORT" root@127.0.0.1 "$@"; }

  echo "   waiting for guest ssh + cloud-init ..."
  ok=0
  for i in $(seq 1 90); do
    if ssh_prep 'cloud-init status --wait >/dev/null 2>&1; command -v ethtool && command -v ncat' >/dev/null 2>&1; then
      ok=1; break
    fi
    sleep 5
  done
  if [ "$ok" != 1 ]; then echo "FATAL: guest did not finish baking (see bake.log)"; kill $BAKE_PID 2>/dev/null || true; exit 1; fi

  echo "   shutting down prep guest ..."
  ssh_prep 'poweroff' 2>/dev/null || true
  wait $BAKE_PID 2>/dev/null || true
  touch .baked
fi

echo
echo "== ready =="
echo "export TERAPLANE_QEMU_TEST=1"
echo "export TERAPLANE_GUEST_IMAGE=$(pwd)/prepared.img"
echo "export TERAPLANE_SSH_KEY=$(pwd)/id_ed25519"
echo
echo "run:  ./run.sh   (or see run.sh for the go test invocation)"
