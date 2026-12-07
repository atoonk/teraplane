#!/usr/bin/env bash
# Milestone-0 gate: 10M pps plain routed through the DUT on the exact two-VLAN
# shape the WireGuard arms use (arm D config), with the capture ledger closing
# and the far-side bracket working. Direction mirrors the encrypt path minus
# crypto: plaintext in on VLAN 2053, routed out on VLAN 2049 toward the peer
# box, delivered = peer box rx_packets_phy.
set -u
. "$(dirname "$0")/lib.sh"
PPS=${PPS:-10m}
SIZE=${SIZE:-64}
DUR=${DUR:-35}

say "generator: $PPS x ${SIZE}B for ${DUR}s from $RIG_PLAIN (VLAN $RIG_VLAN_PLAIN -> DUT)"
cat > "$WORK/gen.sh" <<EOF
#!/bin/bash
sudo pkill -f "/tmp/teractl traffic" 2>/dev/null; sleep 0.5
sudo nohup /tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $RIG_QUEUES -zerocopy \
    -vlan $RIG_VLAN_PLAIN -dst-mac $RIG_DUT_MAC \
    -src-ip $PLAIN_BOX_IP -dst-ip 10.99.0.10 -dst-scatter 32 \
    -flows 256 -pps $PPS -size $SIZE -duration ${DUR}s -json \
    > /tmp/gen.json 2>/tmp/gen.err &
echo started
EOF
push_file "$RIG_PLAIN" "$WORK/gen.sh" /tmp/gen.sh || exit 1
S_plain 'sudo bash /tmp/gen.sh'

sleep 5   # steady state before the window opens
say "capture (W=20, FAR=peer)"
W=20 FAR=peer "$HERE/capture.sh"

say "analyze"
WORK="$WORK" RIG_NIC="$RIG_NIC" python3 "$HERE/analyze.py"

S_plain 'sleep 12; cat /tmp/gen.json 2>/dev/null | tail -2; true'
