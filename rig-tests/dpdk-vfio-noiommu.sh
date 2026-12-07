#!/usr/bin/env bash
# The other way to bind a NIC to vfio-pci -- and why Teraplane refuses it.
#
# vfio normally needs an IOMMU. Where there is none, Linux offers
# `enable_unsafe_noiommu_mode=1`: vfio binds anyway and DPDK addresses the
# device with PHYSICAL addresses (IOVA=PA), because there is no translation
# to hide behind. This datapath hands the NIC virtual addresses, so a port
# opened that way would DMA into whatever happens to live at those physical
# pages. The runner refuses it at open; this script proves the refusal fires
# and captures its exact words for the documentation.
#
# It reboots the lab guest built by dpdk-vfio-guest-host.sh WITHOUT the
# emulated IOMMU, runs the test, and puts the guest back the way it was.
# Nothing outside the guest changes; eno1 and eno2 are never named.
#
# Usage: DUT=user@host [SSH="..."] bash rig-tests/dpdk-vfio-noiommu.sh
set -u
DUT=${DUT:?set DUT=user@host}
SSH=${SSH:-ssh}
LAB=${LAB:-/var/lib/teraplane-lab}
SSHPORT=${SSHPORT:-2222}
GBIN=${GBIN:-/home/lab/bin/teraplane}

pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut() { $SSH "$DUT" "$@"; }
GSSH="ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i $LAB/id_lab -p $SSHPORT lab@127.0.0.1"
vm()  { dut "$GSSH 'bash -s'"; }

# boot_guest <iommu|no-iommu>
boot_guest() {
    local mode="$1" iommu=""
    [ "$mode" = iommu ] && iommu="-device intel-iommu,intremap=on,caching-mode=on,device-iotlb=on"
    # Own call, bracketed pattern: the launch line below carries the very
    # text a pkill would match.
    dut "pkill -f 'qemu-system-x86_64 -name dpdk[l]ab' 2>/dev/null; sleep 2; true" >/dev/null 2>&1
    dut "cd $LAB
     sudo setsid qemu-system-x86_64 -name dpdklab \
       -machine q35,accel=kvm,kernel-irqchip=split -cpu host -smp 8 -m 8G $iommu \
       -drive file=$LAB/disk.qcow2,if=virtio,format=qcow2 \
       -drive file=$LAB/seed.iso,if=virtio,format=raw \
       -netdev user,id=mgmt,hostfwd=tcp:127.0.0.1:$SSHPORT-:22 \
       -device virtio-net-pci,netdev=mgmt,id=nic0 \
       -netdev tap,id=d0,ifname=lab-tap0,script=no,downscript=no,queues=2 \
       -device virtio-net-pci,netdev=d0,id=nic1,mac=52:54:00:be:ef:10,mq=on,rss=on,vectors=10,disable-legacy=on,iommu_platform=on,ats=on \
       -netdev tap,id=d1,ifname=lab-tap1,script=no,downscript=no,queues=2 \
       -device virtio-net-pci,netdev=d1,id=nic2,mac=52:54:00:be:ef:11,mq=on,rss=on,vectors=10,disable-legacy=on,iommu_platform=on,ats=on \
       -nographic -serial file:$LAB/console.log -monitor none \
       </dev/null >$LAB/qemu.log 2>&1 &
     sleep 3; true" >/dev/null 2>&1
    local i
    for i in $(seq 1 40); do
        echo 'echo up' | vm 2>/dev/null | grep -q up && return 0
        sleep 5
    done
    return 1
}

sec "1. boot the guest with no IOMMU at all"
boot_guest no-iommu && ok "guest is up without the emulated IOMMU" || { bad "guest did not come back"; exit 1; }
echo 'ls /sys/kernel/iommu_groups | wc -l' | vm | grep -qx 0 \
    && ok "the guest has no IOMMU groups" || echo "  (guest reports $(echo 'ls /sys/kernel/iommu_groups | wc -l' | vm) iommu groups)"

sec "2. bind anyway, the unsafe way"
cat <<'EOS' | vm
sudo modprobe -r vfio_pci vfio_iommu_type1 vfio 2>/dev/null
sudo modprobe vfio enable_unsafe_noiommu_mode=1
sudo modprobe vfio-pci
cat /sys/module/vfio/parameters/enable_unsafe_noiommu_mode
sudo /usr/local/sbin/lab-devbind
dpdk-devbind.py -s | awk '/drv=vfio-pci/ {print $1}'
EOS
MODE=$(echo 'cat /sys/module/vfio/parameters/enable_unsafe_noiommu_mode' | vm | tr -d '\r\n')
[ "$MODE" = "Y" ] && ok "vfio is in unsafe no-IOMMU mode" || bad "enable_unsafe_noiommu_mode=$MODE"
BDFS=$(echo "dpdk-devbind.py -s | awk '/drv=vfio-pci/ {print \$1}'" | vm | tr -d '\r' | tr '\n' ' ')
NB=$(echo $BDFS | wc -w)
[ "$NB" -ge 1 ] && ok "the data NICs are bound to vfio-pci without an IOMMU: $BDFS" || { bad "nothing bound ($BDFS)"; }
BDF0=$(echo $BDFS | cut -d' ' -f1)

sec "3. Teraplane refuses the port, and says what is wrong"
cat > /tmp/.noiommu.conf <<CONF
system { hostname noiommu; }
interfaces { dp0 { driver dpdk; address 192.0.2.1/24; dpdk { device $BDF0; } } }
routing { table main { } }
CONF
dut "cat > $LAB/.push" < /tmp/.noiommu.conf
dut "scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $LAB/id_lab -P $SSHPORT $LAB/.push lab@127.0.0.1:/tmp/.push"
OUT=$(cat <<EOS | vm
sudo install -m644 /tmp/.push /tmp/n.conf
sudo rm -f /tmp/n.sock
sudo $GBIN -config /tmp/n.conf -socket /tmp/n.sock -state-dir '' -log-level error 2>&1 | tail -3
EOS
)
printf '%s\n' "$OUT" > "${OUTFILE:-/tmp/dpdk-noiommu-refusal.txt}"
echo "  $(printf '%s' "$OUT" | grep -o 'dpdk dp0.*' | cut -c1-400)"
echo "  (full text in ${OUTFILE:-/tmp/dpdk-noiommu-refusal.txt})"
echo "$OUT" | grep -q "IOVA mode" && ok "the daemon refuses the port and names the IOVA mode" || bad "no IOVA refusal: $OUT"
echo "$OUT" | grep -qi "iommu=pt" && ok "the refusal says how to fix it" || bad "the refusal does not say what to do"
echo 'test -S /tmp/n.sock' | vm && bad "the daemon came up on a port it must not drive" || ok "the daemon did not come up"

sec "4. put the guest back"
boot_guest iommu && ok "guest is up again with its IOMMU" || bad "guest did not come back with the IOMMU"
echo 'grep -o intel_iommu=on /proc/cmdline; ls /sys/kernel/iommu_groups | wc -l' | vm | tr '\n' ' ' | sed 's/^/  /'
echo
BDFS=$(echo "dpdk-devbind.py -s | awk '/drv=vfio-pci/ {print \$1}'" | vm | tr -d '\r' | tr '\n' ' ')
[ "$(echo $BDFS | wc -w)" -eq 2 ] && ok "both data NICs are bound again: $BDFS" || bad "after the reboot: '$BDFS'"

echo
echo -e "\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" -eq 0 ]
