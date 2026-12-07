#!/usr/bin/env bash
# validate.sh - the Tailscale forwarding regression check on the 100G rig:
# one 15M rung (must be lossless) + three 20M rungs (median gated against the
# committed baseline). Builds from HEAD, deploys hash-gated, brings up a fresh
# 32-client fleet, measures with the synchronized-window ledger, appends CSV
# rows, and finishes by running gate.py. See README.md for what to expect and
# what a low reading does (and does not) mean.
set -u
. "$(dirname "$0")/lib.sh"
REPO="$(cd "$HERE/../.." && pwd)"
TS=$(date -u +%Y%m%dT%H%M%SZ)
COMMIT=$(git -C "$REPO" rev-parse --short HEAD)
OUT="$HERE/results/tailscale-100g-$TS-$COMMIT.csv"

echo "0) build from HEAD + deploy (hash-gated installs)"
( cd "$REPO" && CGO_ENABLED=0 go build -trimpath -o "$WORK/teraplane" ./cmd/teraplane \
	&& CGO_ENABLED=0 go build -trimpath -o "$WORK/teractl" ./cmd/teractl \
	&& CGO_ENABLED=0 go build -trimpath -o "$WORK/tsswarm" ./cmd/tsswarm \
	&& CGO_ENABLED=0 go build -trimpath -o "$WORK/localcontrol" ./test/tailscale/localcontrol ) || exit 2
GH=$(sha256sum "$WORK/teraplane" | cut -c1-16)
scp_to "$RIG_ROUTER" "$WORK/teraplane" /tmp/teraplane.new
scp_to "$RIG_ROUTER" "$WORK/teractl" /tmp/teractl
# Install by RENAME, never cp onto a running binary (ETXTBSY ran an A/B
# old-vs-old once); then GATE on the installed hash.
S_router "sudo systemctl stop teraplane-x 2>/dev/null; sleep 1; sudo mv -f /tmp/teraplane.new /tmp/teraplane"
got=$(S_router "sha256sum /tmp/teraplane | cut -c1-16")
[ "$got" = "$GH" ] || { echo "*** INSTALL MISMATCH: built $GH, installed $got"; exit 2; }
scp_to "$RIG_ORIGIN" "$WORK/teractl" /tmp/teractl
scp_to "$RIG_ORIGIN" "$WORK/tsswarm" /tmp/tsswarm
scp_to "$RIG_CLIENTS" "$WORK/tsswarm" /tmp/tsswarm
scp_to "$RIG_CLIENTS" "$WORK/localcontrol" /tmp/localcontrol
S_origin "chmod +x /tmp/teractl /tmp/tsswarm"; S_client "chmod +x /tmp/tsswarm /tmp/localcontrol"
echo "   teraplane $GH deployed"

echo "1) fleet up (32 clients, TX fastpath armed: the campaign configuration)"
export EXTRA_ENV="--setenv=TERAPLANE_WG_TX_FASTPATH=1"
bash "$HERE/fleet-up.sh" 32 2>&1 | grep -E "DIRECT|FAILED|approved" | sed 's/^/   /'
S_router "sudo ethtool -K $RIG_NIC ntuple on 2>/dev/null; for id in \$(sudo ethtool -n $RIG_NIC 2>/dev/null|grep -oE 'Filter: [0-9]+'|awk '{print \$2}'); do sudo ethtool -N $RIG_NIC delete \$id 2>/dev/null; done
   sudo ethtool -N $RIG_NIC flow-type udp4 dst-port $RIG_WG_PORT action $RIG_STEER_QUEUE >/dev/null 2>&1; sudo ethtool -X $RIG_NIC equal $RIG_STEER_QUEUE 2>/dev/null"
for i in $(seq 1 30); do
	d=$(S_client "grep -haoE '[0-9]+/[0-9]+ clients DIRECT' /tmp/r1.log 2>/dev/null | tail -1")
	[ -n "$d" ] && { echo "   gate: $d"; break; }
	sleep 5
done

echo "ts,commit,test,offered_mpps,delivered_mpps,loss_pct,oob,cpu_busy_pct,conservation_residual_pct" > "$OUT"
rung() { # rung <pps> <label>
	echo ""; echo "===== OFFERED $1 ====="
	S_origin "sudo pkill -x teractl 2>/dev/null; sleep 2
	    sudo setsid /tmp/teractl traffic gen $RIG_NIC -backend afxdp -queues $RIG_QUEUES -vlan $RIG_VLAN -dst-mac $RIG_ROUTER_MAC -src-ip $RIG_ORIGIN_SINK_IP -dst-ip $RIG_INNER_DST -dst-scatter 32 -size 20 -pps $1 -flows 256 -duration 75s >/tmp/gm.log 2>&1 </dev/null &
	    sleep 18" >/dev/null
	W=25 bash "$HERE/capture.sh" >/dev/null 2>&1
	python3 "$HERE/analyze.py" --csv > "$WORK/an.out" 2>&1
	grep -E "router RX|writeIDs|client RX|rx_out_of_buffer|CONSERVATION|CPU:|STALE" "$WORK/an.out"
	ROW=$(grep '^CSVROW,' "$WORK/an.out" | cut -d, -f2-)
	[ -n "$ROW" ] && echo "$TS,$COMMIT,$2,$ROW" >> "$OUT"
	S_origin "sudo pkill -x teractl 2>/dev/null; true" >/dev/null; sleep 4
}
rung 15000000 15m
rung 20000000 20m
rung 20000000 20m
rung 20000000 20m

echo ""; echo "===== rows -> $OUT ====="; column -s, -t "$OUT"
echo ""
python3 "$HERE/gate.py" "$OUT" "$HERE/results/baseline.csv"
