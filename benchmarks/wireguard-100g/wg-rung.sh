#!/usr/bin/env bash
# One measured rung, decrypt direction: the fleet on RIG_PEER injects inner
# load at an AGGREGATE rate, the DUT decrypts + forwards, delivered is the
# plain box's rx_packets_phy over the same wall window. Assumes fleet-up.sh
# ran (DUT up with wg0, keys staged).
#
#   PPS=10m SIZE=1200 N=32 W=20 TAG=a-dec-1200-10m ./wg-rung.sh
#
# PPS is aggregate inner pps; SIZE is the inner UDP payload in bytes
# (4 = pps stressor, 1200 = tailscale-comparable, 1412 = wire-limit at
# mtu 1440). Results land in results/$TAG.* when TAG is set.
set -u
. "$(dirname "$0")/lib.sh"
PPS=${PPS:-10m}
SIZE=${SIZE:-1200}
N=${N:-32}
W=${W:-20}
TAG=${TAG:-}

PER=$(python3 - "$PPS" "$N" <<'EOF'
import sys
s, n = sys.argv[1], int(sys.argv[2])
mult = 1
if s[-1] in "kK": mult, s = 1e3, s[:-1]
elif s[-1] in "mM": mult, s = 1e6, s[:-1]
print(int(round(float(s) * mult / n)))
EOF
)
DUR=$((W + 25))

# The DUT must be alive BEFORE anything else: build_and_push kills teraplane on
# every box, so a rebuild between rungs leaves the daemon down and the whole
# run reads as "fleet never handshaked".
if ! rc show wireguard >/dev/null 2>&1; then
	echo "FATAL: DUT daemon is not answering (run fleet-up.sh after any rebuild)"
	exit 1
fi

say "rung: $PPS aggregate ($PER pps x $N peers), inner ${SIZE}B, window ${W}s"
cat > "$WORK/fleet-run.sh" <<EOF
#!/bin/bash
sudo pkill -f /tmp/wgswarm; sleep 1
sudo rm -f /tmp/swarm.json /tmp/swarm.err
sudo nohup /tmp/wgswarm load -keys /tmp/wgb-keys.json -n $N \\
    -afxdp $RIG_NIC -queues $RIG_QUEUES -zc -vlan $RIG_VLAN_ENC \\
    -transport-ip $PEER_ENC_IP -port-base $RIG_PEER_PORT_BASE \\
    -dut $DUT_ENC_IP:$RIG_WG_PORT -next-hop-mac $RIG_DUT_MAC \\
    -inject -target $INNER_SINK_IP:9001 -size $SIZE -pps $PER \\
    -duration ${DUR}s -json > /tmp/swarm.json 2>/tmp/swarm.err &
echo started
EOF
push_file "$RIG_PEER" "$WORK/fleet-run.sh" /tmp/fleet-run.sh || exit 1
S_peer 'sudo bash /tmp/fleet-run.sh'

# Wait for every handshake + the ramp before opening the window.
RAMPED=""
for i in $(seq 1 40); do
	if S_peer 'grep -q "ramped to" /tmp/swarm.err && echo yes' | grep -q yes; then
		RAMPED=1
		break
	fi
	sleep 2
done
if [ -z "$RAMPED" ]; then
	echo "FATAL: fleet never ramped; /tmp/swarm.err tail:"
	S_peer 'tail -5 /tmp/swarm.err'
	exit 1
fi
info "fleet ramped; letting it reach steady state"
sleep 4

say "capture (W=$W, FAR=plain)"
W=$W FAR=plain "$HERE/capture.sh"

say "analyze"
WORK="$WORK" RIG_NIC="$RIG_NIC" python3 "$HERE/analyze.py" | tee "$WORK/analysis.txt"

# Let the fleet finish, then pull its truth (sent totals, replay/failed).
S_peer "for i in \$(seq 1 30); do pgrep -f /tmp/wgswarm >/dev/null || break; sleep 1; done; true"
scp_from "$RIG_PEER" /tmp/swarm.json "$WORK/swarm.json"
python3 - "$WORK/swarm.json" "$PER" "$N" <<'EOF'
import json, sys
doc = json.load(open(sys.argv[1]))
per, n = int(sys.argv[2]), int(sys.argv[3])
t, secs = doc["total"], doc["seconds"]
asked = per * n
ach = t["sent"] / secs
print(f"FLEET: sent {t['sent']} in {secs:.0f}s = {ach/1e6:.3f} M/s inner "
      f"(asked {asked/1e6:.3f} M/s, {100*ach/asked:.1f}%)"
      + ("" if ach >= 0.95 * asked else "  <-- GENERATOR-BOUND, rung VOID as a DUT number"))
print(f"FLEET: replayed={t['replayed']} failed={t['failed']} unallowed={t['unallowed']} "
      f"(fleet-side; decrypt-direction loss lives in the DUT ledger above)")
EOF

if [ -n "$TAG" ]; then
	for f in analysis.txt swarm.json s_clientrx s_wg_a s_wg_b; do
		cp "$WORK/$f" "$HERE/results/$TAG.$f" 2>/dev/null
	done
	info "saved results/$TAG.*"
fi
