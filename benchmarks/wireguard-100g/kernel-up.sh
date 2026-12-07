#!/usr/bin/env bash
# Arm C: the SAME box, the SAME fleet, the SAME traffic -- but the DUT is
# Linux kernel WireGuard instead of Teraplane. teraplane stops, the NIC goes back
# to a normal kernel configuration (offloads on, XDP detached), and wg0 is
# built from the same keys.json the Teraplane arms use, so the fleet cannot
# tell the difference: same peer public keys, same allowed-ips, same outer
# endpoint 192.168.49.1:51820.
#
#   N=32 ./kernel-up.sh        # then ./kernel-rung.sh
#   ./kernel-down.sh           # restore the rig for the Teraplane arms
#
# The kernel gets a FAIR configuration on purpose: hardware VLAN offloads
# restored (Teraplane needs them off only because AF_XDP sees raw frames),
# all 48 channels, IRQs spread. An unfair baseline would make the comparison
# worthless in the direction that flatters us.
set -u
. "$(dirname "$0")/lib.sh"
N=${N:-32}

[ -s "$WORK/keys.json" ] || { echo "FATAL: no $WORK/keys.json (run fleet-up.sh first)"; exit 1; }

say "stopping teraplane and returning $RIG_NIC to the kernel"
S_dut 'sudo pkill -f "^/tmp/teraplane "; sleep 1; sudo rm -f /tmp/teraplane.sock; true'
S_dut "sudo ip link set dev $RIG_NIC xdp off 2>/dev/null;
       sudo ethtool -K $RIG_NIC rx-vlan-filter on 2>/dev/null;
       sudo ethtool -K $RIG_NIC rxvlan on 2>/dev/null;
       sudo ethtool -L $RIG_NIC combined $RIG_QUEUES 2>/dev/null;
       sudo ip link set $RIG_NIC up; true"

say "kernel VLANs + forwarding on the DUT"
S_dut "sudo ip link del vlan.$RIG_VLAN_ENC 2>/dev/null;
       sudo ip link del vlan.$RIG_VLAN_PLAIN 2>/dev/null;
       sudo ip link add link $RIG_NIC name vlan.$RIG_VLAN_ENC type vlan id $RIG_VLAN_ENC;
       sudo ip link add link $RIG_NIC name vlan.$RIG_VLAN_PLAIN type vlan id $RIG_VLAN_PLAIN;
       sudo ip addr add $DUT_ENC_IP/24 dev vlan.$RIG_VLAN_ENC;
       sudo ip addr add $DUT_PLAIN_IP/24 dev vlan.$RIG_VLAN_PLAIN;
       sudo ip link set vlan.$RIG_VLAN_ENC up; sudo ip link set vlan.$RIG_VLAN_PLAIN up;
       sudo sysctl -qw net.ipv4.ip_forward=1;
       sudo sysctl -qw net.ipv4.conf.all.rp_filter=0;
       sudo sysctl -qw net.ipv4.conf.default.rp_filter=0; true"

say "rendering the kernel wg0 config from the shared keys ($N peers)"
python3 - "$WORK/keys.json" "$N" "$PEER_ENC_IP" "$RIG_PEER_PORT_BASE" "$RIG_WG_PORT" > "$WORK/wg0.conf" <<'EOF'
import json, sys
kf = json.load(open(sys.argv[1]))
n, peer_ip, base, port = int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
print("[Interface]")
print(f"PrivateKey = {kf['dut']['private']}")
print(f"ListenPort = {port}")
for i in range(n):
    print("\n[Peer]")
    print(f"PublicKey = {kf['peers'][i]['public']}")
    print(f"AllowedIPs = 10.99.{i}.0/24")
    print(f"Endpoint = {peer_ip}:{base+i}")
EOF
push_file "$RIG_DUT" "$WORK/wg0.conf" /tmp/wg0.conf || exit 1

say "bringing up kernel wg0"
cat > "$WORK/kwg-up.sh" <<EOF
#!/bin/bash
set -e
sudo chmod 600 /tmp/wg0.conf
sudo ip link del wg0 2>/dev/null || true
sudo ip link add wg0 type wireguard
sudo wg setconf wg0 /tmp/wg0.conf
sudo ip addr add 10.9.0.1/24 dev wg0
sudo ip link set wg0 mtu 1440 up
sudo ip route replace $INNER_PEER_NET dev wg0
sudo ip route replace $INNER_SINK_NET via $PLAIN_BOX_IP dev vlan.$RIG_VLAN_PLAIN
echo "peers: \$(sudo wg show wg0 peers | wc -l)"
EOF
push_file "$RIG_DUT" "$WORK/kwg-up.sh" /tmp/kwg-up.sh || exit 1
S_dut 'sudo bash /tmp/kwg-up.sh' || exit 1

# The DUT must answer ARP on both VLANs and stay learned in the switch (the
# M0 flooding trap applies to every arm).
mac_refresh_start
info "kernel WireGuard DUT is up: wg0 $DUT_ENC_IP:$RIG_WG_PORT, $N peers"
S_dut 'ip -br addr show wg0; sudo wg show wg0 | head -4'
