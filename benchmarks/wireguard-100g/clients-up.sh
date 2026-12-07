#!/usr/bin/env bash
# Real-client validation: 10 LINUX KERNEL WireGuard clients, each in its own
# network namespace on the peer box, all connected to the Teraplane gateway,
# with an iperf3 server farm on the plain box behind it.
#
#   [.83: 10 netns, kernel wg]  --VLAN 2049-->  [.91 Teraplane wg0]  --VLAN 2053-->  [.69 iperf3 x10]
#    10.99.i.1 in namespace i                    subnet router                        10.77.0.10
#
# This is the opposite of wgswarm: nothing here is ours. The clients are the
# stock kernel implementation with its own replay enforcement, its own timers
# and real TCP on top, so anything Teraplane gets wrong -- reordering past the
# window, duplicates, MTU, rekey stalls -- shows up as degraded iperf numbers,
# not as a counter we might misread.
#
# Reuses $WORK/keys.json: client i gets peers[i]'s private key and its
# 10.99.i.0/24, so the DUT config differs from the fleet arms ONLY in the
# peers' endpoints (each client has its own outer IP; kernel WG needs one
# because ten namespaces cannot share 192.168.49.3).
set -u
. "$(dirname "$0")/lib.sh"
NCLIENTS=${NCLIENTS:-10}
CLIENT_IP_BASE=100 # client i outer = 192.168.49.(100+i)

[ -s "$WORK/keys.json" ] || { echo "FATAL: no $WORK/keys.json (run fleet-up.sh once first)"; exit 2; }

say "iperf3 on both load boxes (idempotent)"
for h in "$RIG_PEER" "$RIG_PLAIN"; do
	rsh "$h" 'which iperf3 >/dev/null 2>&1 || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q iperf3 >/dev/null 2>&1; which iperf3' &
done
wait

say "peer box: stop wgswarm, detach XDP, keep vlan.$RIG_VLAN_ENC"
S_peer "sudo pkill -f /tmp/wgswarm 2>/dev/null; sleep 1;
        sudo ip link set dev $RIG_NIC xdp off 2>/dev/null;
        sudo ip link set vlan.$RIG_VLAN_ENC up; true"

say "building $NCLIENTS kernel WireGuard clients in namespaces"
DUT_PUB=$(python3 -c "import json;print(json.load(open('$WORK/keys.json'))['dut']['public'])")
python3 - "$WORK/keys.json" "$NCLIENTS" > "$WORK/client-keys.txt" <<'EOF'
import json, sys
kf = json.load(open(sys.argv[1]))
for i in range(int(sys.argv[2])):
    print(kf["peers"][i]["private"])
EOF
cat > "$WORK/clients-up-remote.sh" <<EOF
#!/bin/bash
# Runs on the peer box. \$1 = file of client private keys, one per line.
set -u
DUT_PUB="$DUT_PUB"
i=0
while read -r PRIV; do
	ns=wgc\$i
	ip netns del \$ns 2>/dev/null
	ip netns add \$ns
	# macvlan child of the VLAN netdev: its own MAC and outer IP on the
	# encrypted segment, so ten kernel sockets can each bind :51820.
	ip link del mv\$i 2>/dev/null
	ip link add mv\$i link vlan.$RIG_VLAN_ENC type macvlan mode bridge
	ip link set mv\$i netns \$ns
	ip -n \$ns link set lo up
	ip -n \$ns link set mv\$i up
	ip -n \$ns addr add 192.168.49.\$(($CLIENT_IP_BASE + i))/24 dev mv\$i
	# The kernel WireGuard device, from the same key material the fleet uses.
	ip -n \$ns link add wg0 type wireguard
	KEYF=\$(mktemp); echo "\$PRIV" > \$KEYF; chmod 600 \$KEYF
	ip netns exec \$ns wg set wg0 private-key \$KEYF listen-port 51820 \\
	    peer "\$DUT_PUB" endpoint $DUT_ENC_IP:$RIG_WG_PORT \\
	    allowed-ips 0.0.0.0/0 persistent-keepalive 25
	rm -f \$KEYF
	ip -n \$ns addr add 10.99.\$i.1/24 dev wg0
	ip -n \$ns link set wg0 up
	# Everything for the far side goes through the tunnel; Teraplane is the
	# subnet router between 10.99.0.0/16 and 10.77.0.0/16.
	ip -n \$ns route add $INNER_SINK_NET dev wg0
	i=\$((i+1))
done < "\$1"
echo "\$i clients up"
EOF
push_file "$RIG_PEER" "$WORK/clients-up-remote.sh" /tmp/clients-up.sh || exit 1
push_file "$RIG_PEER" "$WORK/client-keys.txt" /tmp/client-keys.txt || exit 1
S_peer 'sudo chmod 600 /tmp/client-keys.txt; sudo bash /tmp/clients-up.sh /tmp/client-keys.txt; sudo rm -f /tmp/client-keys.txt'

say "DUT: Teraplane wg0 with the $NCLIENTS clients as peers"
python3 - "$WORK/keys.json" "$NCLIENTS" "$CLIENT_IP_BASE" "$RIG_WG_PORT" > "$WORK/peers-clients.conf" <<'EOF'
import json, sys
kf = json.load(open(sys.argv[1]))
n, base, port = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
for i in range(n):
    pub = kf["peers"][i]["public"]
    print(f"            peer c{i} {{ public-key {pub}; "
          f"endpoint 192.168.49.{base+i}:{port}; allowed-ips [ 10.99.{i}.0/24 ]; }}")
EOF
WG_DUT_PRIV=$(python3 -c "import json;print(json.load(open('$WORK/keys.json'))['dut']['private'])") \
	"$HERE/dut-up.sh" router-wg "$WORK/peers-clients.conf" || exit 1
mac_refresh_start

say "plain box: iperf3 server farm on $INNER_SINK_IP"
cat > "$WORK/iperf-farm.sh" <<EOF
#!/bin/bash
sudo pkill -x iperf3 2>/dev/null; sleep 0.5
sudo ip addr add $INNER_SINK_IP/32 dev vlan.$RIG_VLAN_PLAIN 2>/dev/null
sudo ip route replace $INNER_PEER_NET via $DUT_PLAIN_IP dev vlan.$RIG_VLAN_PLAIN
sudo ip route del blackhole $INNER_SINK_NET 2>/dev/null
for p in \$(seq 5201 $((5200 + NCLIENTS))); do
	nohup iperf3 -s -B $INNER_SINK_IP -p \$p >/dev/null 2>&1 &
done
sleep 0.5
echo "servers: \$(pgrep -xc iperf3)"
EOF
push_file "$RIG_PLAIN" "$WORK/iperf-farm.sh" /tmp/iperf-farm.sh || exit 1
S_plain 'sudo bash /tmp/iperf-farm.sh'

say "validation: one ping through the tunnel per client"
cat > "$WORK/pingall.sh" <<EOF
#!/bin/bash
ok=0
for i in \$(seq 0 $((NCLIENTS - 1))); do
	if ip netns exec wgc\$i ping -c 1 -W 3 $INNER_SINK_IP >/dev/null 2>&1; then
		ok=\$((ok+1))
	else
		echo "  client \$i: NO PATH"
	fi
done
echo "\$ok/$NCLIENTS clients reach $INNER_SINK_IP through the tunnel"
EOF
push_file "$RIG_PEER" "$WORK/pingall.sh" /tmp/pingall.sh || exit 1
S_peer 'sudo bash /tmp/pingall.sh'
rc show wireguard 2>/dev/null | head -6
