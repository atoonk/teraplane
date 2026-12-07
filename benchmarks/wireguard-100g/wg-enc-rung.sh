#!/usr/bin/env bash
# One measured rung, encrypt direction: teractl gen on the plain box offers
# plaintext across the peers' inner /24s, the DUT encrypts (TX fastpath) and
# sends ciphertext to the fleet, which decrypts inline and counts. Two
# delivered numbers, both reported: wire (peer box rx_packets_phy over the
# capture window) and truth (the fleet's `sunk`), with the fleet's
# replayed/failed as first-class loss counters -- replay is the loss the wire
# math cannot see. Assumes fleet-up.sh ran.
#
#   PPS=8m SIZE=64 N=32 W=20 TAG=a-enc-64-8m ./wg-enc-rung.sh
#
# SIZE here is the generator FRAME size (incl. Ethernet), teractl-style:
# 64 = minimum (pps stressor), 1266 = 1200B inner comparable, 1478 = wire
# limit (1412B inner + 28 IP/UDP + 38 L2/VLAN framing).
# N spreads the load over the first N peers' /24s (8192/N addresses each);
# N=1 concentrates everything on peer 0 -- the replay-reorder worst case.
set -u
. "$(dirname "$0")/lib.sh"
PPS=${PPS:-8m}
SIZE=${SIZE:-64}
N=${N:-32}
W=${W:-20}
TAG=${TAG:-}
DUR=$((W + 30))
SCATTER=$((N * 256))

# The DUT must be alive BEFORE anything else: build_and_push kills teraplane on
# every box, so a rebuild between rungs leaves the daemon down and the whole
# run reads as "fleet never handshaked".
if ! rc show wireguard >/dev/null 2>&1; then
	echo "FATAL: DUT daemon is not answering (run fleet-up.sh after any rebuild)"
	exit 1
fi

say "enc rung: $PPS x ${SIZE}B frames -> $N peers (scatter $SCATTER), window ${W}s"

# 1. The fleet as a pure decrypt+count sink. No injector: the persistent
# keepalive initiates the 32 handshakes.
cat > "$WORK/fleet-sink.sh" <<EOF
#!/bin/bash
sudo pkill -f /tmp/wgswarm; sleep 1
sudo rm -f /tmp/swarm.json /tmp/swarm.err
sudo nohup /tmp/wgswarm load -keys /tmp/wgb-keys.json -n $N \\
    -afxdp $RIG_NIC -queues $RIG_QUEUES -zc -vlan $RIG_VLAN_ENC \\
    -transport-ip $PEER_ENC_IP -port-base $RIG_PEER_PORT_BASE \\
    -dut $DUT_ENC_IP:$RIG_WG_PORT -next-hop-mac $RIG_DUT_MAC \\
    -warmup-timeout 60s -duration ${DUR}s -json > /tmp/swarm.json 2>/tmp/swarm.err &
echo started
EOF
push_file "$RIG_PEER" "$WORK/fleet-sink.sh" /tmp/fleet-sink.sh || exit 1
S_peer 'sudo bash /tmp/fleet-sink.sh'
READY=""
for i in $(seq 1 40); do
	if S_peer 'grep -q "sink-only fleet up" /tmp/swarm.err && echo yes' | grep -q yes; then
		READY=1
		break
	fi
	sleep 2
done
if [ -z "$READY" ]; then
	echo "FATAL: fleet sink never came up; /tmp/swarm.err tail:"
	S_peer 'tail -5 /tmp/swarm.err'
	exit 1
fi
info "fleet sink up ($N sessions)"

# 2. The offered load. dst-scatter walks CONSECUTIVE addresses, so starting
# at the base of peer 0's /24 with N*256 addresses covers exactly the N
# peers' inner networks, 256 dsts each.
cat > "$WORK/enc-gen.sh" <<EOF
#!/bin/bash
sudo pkill -f "/tmp/teractl traffic" 2>/dev/null; sleep 0.5
sudo nohup /tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $RIG_QUEUES -zerocopy \\
    -vlan $RIG_VLAN_PLAIN -dst-mac $RIG_DUT_MAC \\
    -src-ip $PLAIN_BOX_IP -dst-ip 10.99.0.0 -dst-scatter $SCATTER -dport 9001 \\
    -flows 256 -pps $PPS -size $SIZE -duration ${DUR}s -json \\
    > /tmp/gen.json 2>/tmp/gen.err &
echo started
EOF
push_file "$RIG_PLAIN" "$WORK/enc-gen.sh" /tmp/enc-gen.sh || exit 1
S_plain 'sudo bash /tmp/enc-gen.sh'
sleep 6

say "capture (W=$W, FAR=peer)"
W=$W FAR=peer "$HERE/capture.sh"

say "analyze"
WORK="$WORK" RIG_NIC="$RIG_NIC" python3 "$HERE/analyze.py" | tee "$WORK/analysis.txt"

# 3. Truth from both ends after the run drains.
S_peer "for i in \$(seq 1 40); do pgrep -f /tmp/wgswarm >/dev/null || break; sleep 1; done; true"
scp_from "$RIG_PEER" /tmp/swarm.json "$WORK/swarm.json"
S_plain 'sleep 3; tail -c 600 /tmp/gen.json 2>/dev/null; true' > "$WORK/gen.json"
python3 - "$WORK/swarm.json" "$WORK/gen.json" <<'EOF'
import json, re, sys
doc = json.load(open(sys.argv[1]))
t, secs = doc["total"], doc["seconds"]
gen = open(sys.argv[2]).read()
m = re.search(r'"sentPackets":\s*(\d+)', gen)
sent = int(m.group(1)) if m else 0
print(f"GEN:   offered {sent} plaintext pkts over its run")
print(f"FLEET: sunk {t['sunk']} decrypted {t['decrypted']} punted {t['punted']} "
      f"slow-path {t['slowRecv']}")
print(f"FLEET: replayed={t['replayed']} failed={t['failed']} unallowed={t['unallowed']}"
      + ("" if t["replayed"] == 0 else "  <-- REPLAY = silent loss; rung is NOT lossless"))
EOF

if [ -n "$TAG" ]; then
	for f in analysis.txt swarm.json gen.json s_clientrx s_wg_a s_wg_b; do
		cp "$WORK/$f" "$HERE/results/$TAG.$f" 2>/dev/null
	done
	info "saved results/$TAG.*"
fi
