#!/usr/bin/env bash
# sao-sweep.sh: drive the 100G peer-scale sweep from ash-1, orchestrating both
# sao boxes. Reports aggregate Gbit/s, per-client fairness, AND the gateway's
# packet rate sampled during steady state (pps is the currency once packets are
# small; bps alone hides it).
set -u
# sao-1 and sao-2 by management address. With SSHPASS set, ssh logs in with that
# password; without it, with your keys.
: "${SAO1:?set SAO1 to the management address of sao-1}"
S1="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO1"
: "${SAO2:?set SAO2 to the management address of sao-2}"
S2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO2"
CTRL=http://192.168.43.5:34100
TARGET=10.77.0.10:9001
DUR=${DUR:-25}
NLIST=${NLIST:-"1 2 4 8 16 32 48 64"}

pkts() { # echoes "rxpkts txpkts"
	$S1 'sudo /tmp/teractl -socket /tmp/ps-rig/d0.sock show counters 2>/dev/null' \
		| awk '/^rx /{r=$2} /^tx /{t=$2} END{print r" "t}'
}

for n in $NLIST; do
	tag="x$n$RANDOM"
	$S2 "nohup /tmp/tsswarm load -control $CTRL -n $n -prefix $tag -target $TARGET -duration ${DUR}s > /tmp/sw-$n.log 2>&1 &"
	# bring-up is sub-second; wait for streaming to settle, then sample a 10s window
	sleep 8
	read -r r1 t1 <<<"$(pkts)"
	sleep 10
	read -r r2 t2 <<<"$(pkts)"
	# wait for the run to finish
	sleep $((DUR - 10))
	agg=$($S2 "grep -a 'aggregate' /tmp/sw-$n.log" | grep -oE '[0-9.]+ Gbit' | awk '{print $1}')
	spread=$($S2 "grep -a 'per node' /tmp/sw-$n.log" | grep -oE 'spread [0-9.]+x' || true)
	slow=$($S2 "grep -a 'per node' /tmp/sw-$n.log" | grep -oE 'slowest [0-9.]+' | awk '{print $2}')
	fast=$($S2 "grep -a 'per node' /tmp/sw-$n.log" | grep -oE 'fastest [0-9.]+' | awk '{print $2}')
	fails=$($S2 "grep -ac 'failed)' /tmp/sw-$n.log" || echo 0)
	pps=$(awk -v a="$((r2-r1+t2-t1))" 'BEGIN{printf "%.2f", a/10/1e6}')
	printf "N=%-3s aggregate=%-7s Gbit/s  slowest=%-6s fastest=%-6s %-13s gw=%.2f Mpps\n" \
		"$n" "${agg:-?}" "${slow:--}" "${fast:--}" "${spread:-}" "$pps"
	sleep 4
done
