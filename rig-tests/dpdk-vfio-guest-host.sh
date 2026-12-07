#!/usr/bin/env bash
# Build the VM that lets us test exclusive vfio -- a NIC taken from the
# kernel outright -- on a box whose only NICs are ConnectX.
#
# WHY A VM. `driver dpdk` was validated on the rig's ConnectX through
# bifurcation: the kernel keeps the netdev and the PMD drives the card
# beside it. The other half of DPDK, the traditional one, is a device bound
# to vfio-pci with NO netdev at all: no MAC, no ifindex, no sysfs queue
# count, host-stack traffic with nowhere to go but the graph. sao-1 cannot
# run that on its own hardware (Mellanox is bifurcated by design -- see
# dpdk-vfio-mellanox.sh -- and eno1 is management), so the exclusive path
# runs inside a guest: two virtio-net NICs, an emulated IOMMU so the EAL
# gets IOVA=VA, hugepages, and the same teraplane binary.
#
# The guest's two data NICs sit on host taps that live in netns lab-a and
# lab-b, which play the two neighbours. eno1 and eno2 are never named.
#
# Usage: DUT=user@host [SSH="..."] bash rig-tests/dpdk-vfio-guest-host.sh [--recreate]
# Then:  bash rig-tests/dpdk-vfio-guest.sh
set -u
DUT=${DUT:?set DUT=user@host}
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
LAB=${LAB:-/var/lib/teraplane-lab}
IMG_URL=${IMG_URL:-https://cloud-images.ubuntu.com/releases/24.04/release/ubuntu-24.04-server-cloudimg-amd64.img}
SSHPORT=${SSHPORT:-2222}
MEM=${MEM:-8G}
CPUS=${CPUS:-8}
RECREATE=""
[ "${1:-}" = "--recreate" ] && RECREATE=1

dut() { $SSH "$DUT" "$@"; }
say() { echo -e "\033[1;36m== $* ==\033[0m"; }

say "packages and the base image"
dut "sudo mkdir -p $LAB && sudo chown \$(id -u):\$(id -g) $LAB
     command -v qemu-system-x86_64 >/dev/null && command -v cloud-localds >/dev/null || {
        sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q qemu-system-x86 qemu-utils cloud-image-utils >/dev/null; }
     cd $LAB
     [ -f base.img ] || curl -fsSL -o base.img '$IMG_URL'
     ls -la base.img"

say "guest disk and cloud-init seed"
# The guest key lives on the host: the suite drives the guest over ssh, and a
# password would need an expect(1) dance.
dut "cd $LAB && { [ -f id_lab ] || ssh-keygen -q -t ed25519 -N '' -f id_lab -C teraplane-lab; }"
KEY=$(dut "cat $LAB/id_lab.pub" | tr -d '\r\n')

# cloud-config is built HERE, in a QUOTED heredoc, and piped over. Written as
# an unquoted heredoc nested inside the ssh command it went through two rounds
# of expansion: the $(lspci ...) in the bind script ran on the HOST at write
# time, and what landed in the guest was the host's own PCI addresses with
# every loop variable already emptied. It ran, reported success, and bound
# nothing.
cat <<'YAML' | sed "s|__KEY__|$KEY|" | dut "cat > $LAB/user-data"
#cloud-config
hostname: dpdklab
users:
  - name: lab
    sudo: ALL=(ALL) NOPASSWD:ALL
    shell: /bin/bash
    ssh_authorized_keys: [ __KEY__ ]
package_update: true
packages: [ dpdk, pciutils, iproute2, tcpdump, iperf3 ]
write_files:
  # Hugepages and the IOMMU are the two things exclusive vfio cannot do
  # without: with no IOMMU the EAL falls back to physical addresses, and this
  # datapath, which hands the NIC virtual ones, refuses to start.
  - path: /etc/default/grub.d/99-dpdk.cfg
    content: |
      GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT intel_iommu=on iommu=pt default_hugepagesz=2M hugepagesz=2M hugepages=1024"
  - path: /etc/modules-load.d/vfio-pci.conf
    content: |
      vfio-pci
  # Bind the two data NICs at boot, by PCI address: once devbound they have
  # no name, so this has to work with no netdev left to look one up by. The
  # NIC carrying the ssh session is found through the default route and
  # skipped (dpdk-devbind refuses an active interface too, but the skip is
  # what makes the intent readable).
  - path: /usr/local/sbin/lab-devbind
    permissions: '0755'
    content: |
      #!/bin/bash
      set -e
      modprobe vfio-pci
      mgmtdev=$(ip -o route get 10.0.2.2 | grep -o 'dev [^ ]*' | cut -d' ' -f2)
      mgmtbdf=$(basename "$(readlink -f /sys/class/net/$mgmtdev/device)")
      for bdf in $(lspci -Dn -d 1af4:1041 | cut -d' ' -f1) $(lspci -Dn -d 1af4:1000 | cut -d' ' -f1); do
          if [ "$bdf" = "$mgmtbdf" ]; then
              continue
          fi
          dpdk-devbind.py --bind=vfio-pci "$bdf" || true
      done
  - path: /etc/systemd/system/lab-devbind.service
    content: |
      [Unit]
      Description=Bind the lab data NICs to vfio-pci
      After=network-pre.target
      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/lab-devbind
      RemainAfterExit=yes
      [Install]
      WantedBy=multi-user.target
runcmd:
  - update-grub
  - systemctl enable lab-devbind.service
  - reboot
YAML
dut "cd $LAB
     # A stable instance-id: cloud-init runs once per id, so bumping it would
     # re-provision and reboot the guest on every invocation. Edited the
     # cloud-config above? Pass --recreate.
     printf 'instance-id: dpdklab-1\nlocal-hostname: dpdklab\n' > meta-data
     cloud-localds seed.iso user-data meta-data
     if [ -n '$RECREATE' ] || [ ! -f disk.qcow2 ]; then
         rm -f disk.qcow2
         qemu-img create -f qcow2 -F qcow2 -b base.img disk.qcow2 20G >/dev/null
     fi
     ls -la seed.iso disk.qcow2"

say "host side of the wire: two netns neighbours on two taps"
# A previous VM has the taps open, and a tap that is in use cannot be deleted
# and re-added -- which aborted this section halfway through and left one
# namespace empty. Stop the VM first. Its own ssh call, with a bracketed
# pattern: `pkill -f` matches whole command lines, including the one that
# carries the pattern.
dut "pkill -f 'qemu-system-x86_64 -name dpdk[l]ab' 2>/dev/null; sleep 2; true"
# lab-a and lab-b are the peers. Each is a netns holding one end of a veth
# whose other end is bridged to the guest's tap -- a tap cannot live in a
# netns and be a QEMU backend in the root namespace at once, so the tap
# stays in root and a veth carries it into the namespace.
dut "sudo bash -s" <<'HOSTNET'
set -e
for i in 0 1; do
    ns=lab-$([ $i = 0 ] && echo a || echo b)
    ip netns del $ns 2>/dev/null || true
    ip link del lab-br$i 2>/dev/null || true
    ip link del lab-v$i 2>/dev/null || true
    ip tuntap del dev lab-tap$i mode tap 2>/dev/null || true
    ip link del lab-tap$i 2>/dev/null || true

    ip netns add $ns
    # multi_queue, or QEMU's `queues=2` fails outright ("could not configure
    # /dev/net/tun: Invalid argument") -- and two queues is the point: the
    # guest's virtio NIC has to be able to open more than one.
    ip tuntap add dev lab-tap$i mode tap multi_queue
    ip link add lab-v$i type veth peer name lab-p$i
    ip link add name lab-br$i type bridge
    ip link set lab-tap$i master lab-br$i
    ip link set lab-v$i   master lab-br$i
    ip link set lab-p$i netns $ns
    ip link set lab-tap$i up; ip link set lab-v$i up; ip link set lab-br$i up
    ip netns exec $ns ip link set lo up
    ip netns exec $ns ip link set lab-p$i up
done
# lab-a 192.0.2.0/24 + 2001:db8:a::/64, lab-b 198.51.100.0/24 + 2001:db8:b::/64,
# the guest is .1 on both and each side routes the other through it.
ip netns exec lab-a ip addr add 192.0.2.2/24 dev lab-p0
ip netns exec lab-a ip -6 addr add 2001:db8:a::2/64 dev lab-p0
ip netns exec lab-a ip route add 198.51.100.0/24 via 192.0.2.1
ip netns exec lab-a ip -6 route add 2001:db8:b::/64 via 2001:db8:a::1
ip netns exec lab-b ip addr add 198.51.100.2/24 dev lab-p1
ip netns exec lab-b ip -6 addr add 2001:db8:b::2/64 dev lab-p1
ip netns exec lab-b ip route add 192.0.2.0/24 via 198.51.100.1
ip netns exec lab-b ip -6 route add 2001:db8:a::/64 via 2001:db8:b::1
echo "netns ready:"; ip netns list
HOSTNET

say "boot the guest"
# rss=on is not decoration: DPDK configures a port for RSS as soon as it opens
# more than one receive queue, and a virtio device without VIRTIO_NET_F_RSS
# answers dev_configure with -95 (Operation not supported). QEMU does the
# hashing in software.
# q35 + split irqchip + intel-iommu is what gives the guest an IOMMU, and
# iommu_platform=on is what makes the virtio NICs go through it -- without
# that flag virtio DMA bypasses translation and the guest's vfio driver has
# nothing to program. Management is user-mode networking (no bridge to the
# host's real NICs, so nothing here can reach eno1/eno2).
# Stopping a previous VM is its OWN ssh call, and the pattern is bracketed.
# `pkill -f` matches whole command lines, and the launch command line below
# contains the literal `-name dpdklab`: run in one call, the pkill killed the
# shell that was about to start qemu -- twice, silently, with no log written
# because the redirect had not happened yet.
dut "pkill -f 'qemu-system-x86_64 -name dpdk[l]ab' 2>/dev/null; sleep 1; true"
dut "cd $LAB
     TAP0MAC=52:54:00:be:ef:10; TAP1MAC=52:54:00:be:ef:11
     sudo setsid qemu-system-x86_64 -name dpdklab \
       -machine q35,accel=kvm,kernel-irqchip=split -cpu host -smp $CPUS -m $MEM \
       -device intel-iommu,intremap=on,caching-mode=on,device-iotlb=on \
       -drive file=$LAB/disk.qcow2,if=virtio,format=qcow2 \
       -drive file=$LAB/seed.iso,if=virtio,format=raw \
       -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:$SSHPORT-:22 \
       -device virtio-net-pci,netdev=mgmt,id=nic0 \
       -netdev tap,id=d0,ifname=lab-tap0,script=no,downscript=no,queues=2 \
       -device virtio-net-pci,netdev=d0,id=nic1,mac=\$TAP0MAC,mq=on,rss=on,vectors=10,disable-legacy=on,iommu_platform=on,ats=on \
       -netdev tap,id=d1,ifname=lab-tap1,script=no,downscript=no,queues=2 \
       -device virtio-net-pci,netdev=d1,id=nic2,mac=\$TAP1MAC,mq=on,rss=on,vectors=10,disable-legacy=on,iommu_platform=on,ats=on \
       -nographic -serial file:$LAB/console.log -monitor none \
       </dev/null >$LAB/qemu.log 2>&1 &
     sleep 3; echo launched"
dut "pgrep -f 'qemu-system-x86_64 -name dpdk[l]ab' >/dev/null && echo 'qemu running' || { tail -20 $LAB/qemu.log; exit 1; }"

say "waiting for the guest (first boot installs packages and reboots once)"
for i in $(seq 1 90); do
    if dut "ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1 'cloud-init status --wait >/dev/null 2>&1; echo up'" 2>/dev/null | grep -q up; then
        echo "  guest reachable after $((i*10))s"; break
    fi
    sleep 10
done
dut "ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1 \
     'uname -r; grep -o \"intel_iommu=on\" /proc/cmdline; grep HugePages_Total /proc/meminfo; lspci -Dnn | grep -i ethernet; dpdk-devbind.py -s | head -20'"

say "copy the tagged binaries in"
$SCP bin/teraplane "$DUT:$LAB/teraplane" && $SCP bin/teractl "$DUT:$LAB/teractl"
dut "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1 'mkdir -p ~/bin'
     scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB/id_lab -P $SSHPORT $LAB/teraplane $LAB/teractl lab@127.0.0.1:bin/
     ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1 'chmod +x bin/*; ls -la bin/'"

echo
echo "guest is up. Shell:  ssh -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1   (from $DUT)"
echo "next: DUT=$DUT bash rig-tests/dpdk-vfio-guest.sh"
