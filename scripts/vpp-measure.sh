#!/usr/bin/env bash
# vpp-measure.sh <queues> <pktsize> <dur> — one VPP af_xdp measurement using
# the same counters as scale-bench.sh. VPP must already be up (vpp-afxdp-phase).
set -e
NQ=$1; PS=${2:-64}; DUR=${3:-10}
: "${ASH2:?set ASH2 to the management address of the second lab host}"
SSH2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH2"
V="vppctl -s /run/vpp-teraplane/cli.sock"

ash1() { ethtool -S eno2 | awk '/^ *rx_pkts_nic:|^ *tx_pkts_nic:|^ *rx_missed_errors:/{printf "%s ", $2}'; }
ash2() { $SSH2 "ethtool -S eno2 | awk '/^ *rx_pkts_nic:|^ *rx_missed_errors:/{printf \"%s \", \$2}'"; }

$V clear runtime; $V clear errors
read -r a2rx0 a2m0 <<< "$(ash2)"
read -r rx0 tx0 m0 <<< "$(ash1)"
mpstat -P ALL $DUR 1 > /tmp/vpp-mp.tmp &
MP=$!
sleep $DUR
read -r rx1 tx1 m1 <<< "$(ash1)"
read -r a2rx1 a2m1 <<< "$(ash2)"
wait $MP
BUSY=$(awk '/Average/ && $2 ~ /^[0-9]+$/ {b += (100-$NF)/100} END {printf "%.2f", b}' /tmp/vpp-mp.tmp)
HOT=$(awk '/Average/ && $2 ~ /^[0-9]+$/ && (100-$NF)>15 {printf "%s:%.0f%% ", $2, 100-$NF}' /tmp/vpp-mp.tmp)
python3 -c "
acc=(${rx1}-${rx0})/${DUR}/1e6; miss=(${m1}-${m0})/${DUR}/1e6
fwd=(${tx1}-${tx0})/${DUR}/1e6; dl=(${a2rx1}-${a2rx0})/${DUR}/1e6
print(f'vpp,${NQ},${PS},1,{acc:.3f},{miss:.3f},{fwd:.3f},{dl:.3f},{(${a2m1}-${a2m0})/${DUR}/1e6:.3f},{100*(1-fwd/(acc+miss)) if acc+miss>0 else 0:.1f},${BUSY},{fwd/${BUSY} if ${BUSY}>0 else 0:.3f},\"${HOT}\"')"
$V show runtime | awk '$2=="active" || $2=="polling" || /Name/' | head -12 > /tmp/vpp-runtime-${NQ}q.txt