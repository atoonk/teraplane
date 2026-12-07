#!/usr/bin/env bash
# Isolated-VPP VXLAN-encap microbenchmark (software, no NIC) — the VPP half of
# the teraplane-vs-VPP VXLAN comparison. A packet-generator streams tenant L2 frames
# into a bridge domain whose only other member is a VXLAN tunnel; VPP encapsulates
# each and `show runtime` reports per-node clocks/packet + vector rate. Runs a
# SEPARATE vpp instance (prefix vpp-vxbench) so the system service is untouched.
#   sudo benchmarks/perf-suite/vxlan-vpp-setup.sh
set -euo pipefail
CONF=/tmp/vpp-vxbench.conf
mkdir -p /run/vpp-vxbench
cat > "$CONF" <<CFG
unix { nodaemon cli-listen /run/vpp-vxbench/cli.sock runtime-dir /run/vpp-vxbench log /tmp/vpp-vxbench.log }
api-segment { prefix vpp-vxbench }
socksvr { socket-name /run/vpp-vxbench/api.sock }
statseg { socket-name /run/vpp-vxbench/stats.sock }
cpu { main-core 0 corelist-workers 1 }
buffers { buffers-per-numa 131072 }
plugins { plugin dpdk_plugin.so { disable } plugin af_xdp_plugin.so { disable } }
CFG
pkill -f vpp-vxbench 2>/dev/null || true; sleep 1
/usr/bin/vpp -c "$CONF" >/tmp/vpp-vxbench.out 2>&1 &
sleep 3
V="vppctl -s /run/vpp-vxbench/cli.sock"
$V create packet-generator interface pg0
$V create packet-generator interface pg1
$V set interface state pg0 up; $V set interface state pg1 up
$V set interface ip address pg1 10.0.0.1/24
$V set ip neighbor pg1 10.0.0.9 02:00:00:00:00:22
$V create vxlan tunnel src 10.0.0.1 dst 10.0.0.9 vni 100
$V create bridge-domain 1
$V set interface l2 bridge pg0 1
$V set interface l2 bridge vxlan_tunnel0 1
$V l2fib add 02:bb:00:00:00:02 1 vxlan_tunnel0 static
# 64B tenant frame: dst 02bb..02 (-> tunnel), src 02aa..01, IPv4/UDP
HEX=02bb0000000202aa0000000108004500003200010000401100000a00010114000005 03e8 07d0 001e 0000 00000000000000000000000000000000000000000000
$V packet-generator new "name tenant limit -1 node ethernet-input interface pg0 size 64-64 data { hex 0x$(echo $HEX|tr -d ' ') }"
$V clear runtime; $V clear interfaces
$V packet-generator enable-stream tenant
sleep 6
$V packet-generator disable-stream tenant
echo "=== VPP VXLAN-encap runtime (clocks/packet per node, vector rate = Mpps) ==="
$V show runtime | grep -iE 'vector rates|vxlan|l2-|ip4-rewrite|ethernet-input|pg-input'
$V quit 2>/dev/null || true; pkill -f vpp-vxbench 2>/dev/null || true
