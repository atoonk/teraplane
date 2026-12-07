#!/usr/bin/env bash
# vpp-afxdp-phase.sh <queues> — measure VPP's native af_xdp plugin on eno2
# in the same topology as scale-bench.sh (run from the repo root; sender/sink
# management is manual or via scale-bench's helpers).
#
# Prereqs: tailscaled-afxdp stopped, system vpp service stopped, eno2 channel
# count already set to <queues> with IRQ affinity (scale-bench set_queues).
set -e
NQ=${1:-1}
V="vppctl -s /run/vpp-teraplane/cli.sock"
: "${ASH2:?set ASH2 to the management address of the second lab host}"
: "${ASH3:?set ASH3 to the management address of the third lab host}"
ASH2MAC=$(${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH2 cat /sys/class/net/vlan.2131/address)
ASH3MAC=$(${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH3 cat /sys/class/net/vlan.2131/address)

rm -f /dev/shm/vpp-teraplane-*
mkdir -p /run/vpp-teraplane
vpp -c "$(dirname "$0")/vpp-afxdp-startup.conf" > /tmp/vpp-afxdp-run.log 2>&1 &
VPID=$!
for i in $(seq 40); do $V show version >/dev/null 2>&1 && break; sleep 0.5; done
$V show version >/dev/null || { echo "vpp did not start (/tmp/vpp-afxdp-run.log)"; exit 1; }

$V create interface af_xdp host-if eno2 name xdp0 num-rx-queues $NQ rx-queue-size 4096 tx-queue-size 4096
# 802.1Q handling: rx-vlan-offload is off on eno2, so frames arrive tagged;
# the dot1q subinterface untags RX and tags TX in software.
$V create sub-interfaces xdp0 2131 dot1q 2131 exact-match
# VPP invents a MAC for af_xdp interfaces; pin the real one or every packet
# punts on "l3 mac mismatch" (same gotcha as the af_packet phase)
$V set interface mac address xdp0 $(cat /sys/class/net/eno2/address)
$V set interface state xdp0 up
$V set interface state xdp0.2131 up
$V set interface ip address xdp0.2131 10.1.0.1/16
$V set interface ip address xdp0.2131 10.2.0.1/16
$V ip route add 1.0.0.0/16 via 10.2.0.2 xdp0.2131
$V ip route add 10.3.0.0/16 via 10.3.0.2 xdp0.2131
$V set ip neighbor static xdp0.2131 10.2.0.2 $ASH2MAC
$V set ip neighbor static xdp0.2131 10.3.0.2 $ASH3MAC
# spread the af_xdp RX queues across the workers, one each
for q in $(seq 0 $((NQ-1))); do
    $V set interface rx-placement xdp0 queue $q worker $q 2>/dev/null || true
done
$V set interface rx-mode xdp0 polling
sleep 3
echo "--- interface state ---"
$V show hardware-interfaces brief
$V show af_xdp 2>/dev/null || true
echo "vpp ready (pid $VPID); stop with: kill $VPID"
