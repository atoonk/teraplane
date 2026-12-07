#!/usr/bin/env bash
# What happens when you take a ConnectX away from the kernel, and how to
# put it back.
#
# The traditional DPDK mode is `dpdk-devbind.py --bind=vfio-pci <bdf>`: the
# kernel driver lets go, the netdev disappears, and the PMD owns the card.
# That is NOT how a Mellanox card works. DPDK's mlx5 PMD is bifurcated --
# it drives the card through the kernel's own mlx5_core and libibverbs, so
# a ConnectX bound to vfio-pci is invisible to it (DPDK 23.11 mlx5.rst:
# "User space I/O kernel modules (uio and igb_uio) are not used").
#
# This script proves that on the rig rather than asserting it, records the
# exact failures for the documentation, and -- the part that matters --
# proves the card comes all the way back afterwards: same MAC, link up,
# both cross-wire suites green.
#
#   DUT (sao-1) eno2 = 0000:c1:00.1, ConnectX-6 Dx, IOMMU group 41 alone
#
# eno1 = 0000:c1:00.0 is MANAGEMENT and the only way into the box. It is
# never named here, and every step that touches a device refuses any BDF
# that is not eno2's. The two functions are in separate IOMMU groups, so
# binding eno2 cannot drag eno1 with it -- that is checked, not assumed.
#
# Usage: DUT=user@host [SSH="sshpass -p pw ssh -o ..."] [BIN=/tmp/m6/teraplane.dpdk]
#        bash rig-tests/dpdk-vfio-mellanox.sh
set -u
DUT=${DUT:?set DUT=user@host}
SSH=${SSH:-ssh}
BIN=${BIN:-/tmp/m6/teraplane.dpdk}
IFACE=${IFACE:-eno2}
MGMT=${MGMT:-eno1}
OUT=${OUT:-/tmp/vfio-mellanox}

pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
dut() { $SSH "$DUT" "$@"; }

mkdir -p "$OUT"

sec "0. snapshot and safety"

BDF=$(dut "basename \$(readlink -f /sys/class/net/$IFACE/device)" | tr -d '\r\n')
MGMT_BDF=$(dut "basename \$(readlink -f /sys/class/net/$MGMT/device)" | tr -d '\r\n')
case "$BDF" in
    0000:*) ;;
    *) echo "cannot resolve $IFACE to a PCI address (got '$BDF')"; exit 1 ;;
esac
# The refusal that makes the rest of the script safe to run: the device we
# are about to unbind must not be the one management rides on. Checked by
# address, not by name, because the name is what a typo gets wrong.
if [ "$BDF" = "$MGMT_BDF" ]; then
    echo "REFUSING: $IFACE and $MGMT are the same device ($BDF)"; exit 1
fi
echo "  $IFACE = $BDF   ($MGMT = $MGMT_BDF, untouched)"

# A vfio bind takes the whole IOMMU group. If management shared the group,
# unbinding eno2 would take eno1 down with it and the box would be gone.
GRP=$(dut "basename \$(readlink -f /sys/bus/pci/devices/$BDF/iommu_group)" | tr -d '\r\n')
GRP_DEVS=$(dut "ls /sys/bus/pci/devices/$BDF/iommu_group/devices/" | tr -d '\r' | tr '\n' ' ')
echo "  IOMMU group $GRP holds: $GRP_DEVS"
if [ "$(echo $GRP_DEVS)" = "$BDF" ]; then
    ok "the device is alone in IOMMU group $GRP (management cannot be dragged along)"
else
    bad "IOMMU group $GRP holds more than $BDF -- refusing to bind"; exit 1
fi

MAC0=$(dut "cat /sys/class/net/$IFACE/address" | tr -d '\r\n')
DRV0=$(dut "basename \$(readlink -f /sys/bus/pci/devices/$BDF/driver)" | tr -d '\r\n')
dut "dpdk-devbind.py -s" > "$OUT/devbind-before.txt" 2>&1
echo "  before: $IFACE mac=$MAC0 driver=$DRV0"
[ "$DRV0" = "mlx5_core" ] && ok "starts on mlx5_core" || bad "starts on $DRV0, expected mlx5_core"

sec "1. take it from the kernel"

dut "sudo pkill -9 -f 'teraplane[.a-z]* -config' 2>/dev/null
     for i in \$(seq 1 40); do pgrep -f 'teraplane[.a-z]* -config' >/dev/null || break; sleep 0.5; done
     sudo ip link del $IFACE.2043 2>/dev/null
     sudo modprobe vfio-pci
     sudo dpdk-devbind.py --bind=vfio-pci $BDF" >"$OUT/bind.log" 2>&1
BOUND=$(dut "basename \$(readlink -f /sys/bus/pci/devices/$BDF/driver) 2>/dev/null" | tr -d '\r\n')
if [ "$BOUND" = "vfio-pci" ]; then ok "bound to vfio-pci"; else bad "bind left it on '$BOUND' ($(cat $OUT/bind.log | tail -2 | tr '\n' ' '))"; fi
dut "test -e /sys/class/net/$IFACE" && bad "the netdev survived the bind" || ok "the kernel netdev is gone"
dut "test -e /dev/vfio/$GRP" && ok "/dev/vfio/$GRP exists (the group is claimed)" || bad "no /dev/vfio/$GRP"
dut "test -e /sys/class/net/$MGMT && ip -br addr show $MGMT" >/dev/null 2>&1 \
    && ok "management ($MGMT) is untouched and we are still logged in" \
    || { bad "management is gone"; }

sec "2. what DPDK says about a devbound ConnectX"

# testpmd first: the reference tool, so the result cannot be blamed on
# packetio or on this daemon.
dut "sudo dpdk-testpmd -a $BDF --in-memory -- --total-num-mbufs 4096 --auto-start --stats-period 0 </dev/null" \
    >"$OUT/testpmd.txt" 2>&1
TP=$(grep -iE "no probed|no ethernet|cannot|not supported|Error" "$OUT/testpmd.txt" | head -3 | tr '\n' ' ')
echo "  testpmd: ${TP:-<no error text>}"
grep -qiE "no probed ethernet devices|no available.*port" "$OUT/testpmd.txt" \
    && ok "testpmd probes no port: the mlx5 PMD does not see a vfio-bound card" \
    || bad "testpmd found a port -- the bifurcation assumption is wrong, read $OUT/testpmd.txt"

# Then the daemon, which is what an operator would actually run.
CONF=$(cat <<CONF
system { hostname vfiodut; }
interfaces {
    dp0 { driver dpdk; address 192.168.43.1/24; dpdk { device $BDF; } }
}
CONF
)
printf '%s\n' "$CONF" | dut "sudo tee /tmp/vfio.conf >/dev/null"
dut "sudo $BIN -config /tmp/vfio.conf -socket /tmp/vfio.sock -state-dir '' -log-level info </dev/null" \
    >"$OUT/teraplane.txt" 2>&1
GV=$(grep -iE "dpdk dp0|error|failed" "$OUT/teraplane.txt" | head -3 | tr '\n' ' ')
echo "  teraplane: ${GV:-<no error text>}"
grep -qi "dp0" "$OUT/teraplane.txt" && ok "teraplane refuses the device and names it" || bad "no error naming dp0 in $OUT/teraplane.txt"
dut "test -S /tmp/vfio.sock" && bad "the daemon came up on a device it cannot drive" || ok "the daemon did not come up"

sec "3. give it back to the kernel"

dut "sudo dpdk-devbind.py --bind=mlx5_core $BDF; sleep 3" >"$OUT/unbind.log" 2>&1
for i in $(seq 1 20); do dut "test -e /sys/class/net/$IFACE" && break; sleep 1; done
MAC1=$(dut "cat /sys/class/net/$IFACE/address 2>/dev/null" | tr -d '\r\n')
DRV1=$(dut "basename \$(readlink -f /sys/bus/pci/devices/$BDF/driver) 2>/dev/null" | tr -d '\r\n')
[ "$DRV1" = "mlx5_core" ] && ok "back on mlx5_core" || bad "driver is '$DRV1'"
[ "$MAC1" = "$MAC0" ] && ok "same MAC ($MAC1)" || bad "MAC changed: $MAC0 -> '$MAC1'"
dut "sudo ip link set $IFACE up; sleep 6; cat /sys/class/net/$IFACE/operstate" >/dev/null 2>&1
OPER=$(dut "cat /sys/class/net/$IFACE/operstate" | tr -d '\r\n')
[ "$OPER" = "up" ] && ok "link is up again" || bad "operstate is '$OPER'"
dut "dpdk-devbind.py -s" > "$OUT/devbind-after.txt" 2>&1
# Compare what management actually depends on -- its netdev, its driver and
# that it is active. NOT the whole line: `unused=` grows a vfio-pci entry the
# moment the module is loaded anywhere on the box, which made a byte-for-byte
# comparison report a management change that had not happened.
mgmt_fields() { grep "$1" "$2" | grep -o 'if=[^ ]*\|drv=[^ ]*\|\*Active\*' | sort | tr '\n' ' '; }
B=$(mgmt_fields "$MGMT_BDF" "$OUT/devbind-before.txt"); A=$(mgmt_fields "$MGMT_BDF" "$OUT/devbind-after.txt")
if [ "$B" = "$A" ] && [ -n "$B" ]; then
    ok "management is unchanged: $A"
else
    bad "the $MGMT_BDF binding changed: '$B' -> '$A'"
fi

echo
echo "recovery proven? run the cross-wire suites next (both must be green):"
echo "  DUT=$DUT PEER=... BIN=/tmp/m6/teraplane.xwire RC=/tmp/m6/teractl.xwire bash rig-tests/mlx5-crosswire.sh"
echo "  DRIVER=dpdk DUT=$DUT PEER=... BIN=$BIN RC=/tmp/m6/teractl.dpdk bash rig-tests/mlx5-crosswire.sh"
echo
echo "logs in $OUT/"
echo -e "\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" -eq 0 ]
