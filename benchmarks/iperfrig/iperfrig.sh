#!/usr/bin/env bash
# L3 iperf rig, offloads ON. gen 10.1.0.2 <-> [fwd 10.1.0.1/10.2.0.1] <-> sink 10.2.0.2
# $1 = "on" or "off" for veth offloads.
OFF=${1:-on}
for ns in gen sink; do sudo ip netns del $ns 2>/dev/null; done
for l in gveth sveth; do sudo ip link del $l 2>/dev/null; done
sudo ip netns add gen; sudo ip netns add sink
sudo ip link add gveth type veth peer name gveth-p netns gen
sudo ip link add sveth type veth peer name sveth-p netns sink
if [ "$OFF" = on ]; then FEAT="gro on gso on tso on tx on rx on"; else FEAT="gro off gso off tso off tx off rx off"; fi
for l in gveth sveth; do sudo ip link set $l up; sudo ethtool -K $l $FEAT >/dev/null 2>&1; done
sudo ip -n gen  link set gveth-p up; sudo ip netns exec gen  ethtool -K gveth-p $FEAT >/dev/null 2>&1
sudo ip -n sink link set sveth-p up; sudo ip netns exec sink ethtool -K sveth-p $FEAT >/dev/null 2>&1
sudo ip -n gen  addr add 10.1.0.2/24 dev gveth-p; sudo ip -n gen  route add 10.2.0.0/24 via 10.1.0.1
sudo ip -n sink addr add 10.2.0.2/24 dev sveth-p; sudo ip -n sink route add 10.1.0.0/24 via 10.2.0.1
# iperf3 servers both ends (both directions)
sudo ip netns exec gen  iperf3 -s -D >/dev/null 2>&1
sudo ip netns exec sink iperf3 -s -D >/dev/null 2>&1
echo "iperf rig up (offloads $OFF)"
