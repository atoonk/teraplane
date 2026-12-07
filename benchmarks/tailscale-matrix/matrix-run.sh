#!/usr/bin/env bash
# matrix-run.sh <arm-label> <proto tcp|udp> <dir up|down> <size> <N> [dur]
# One cell of the suite: runs the load, reads every counter that matters, and
# prints one self-contained result row.
#
#   up   = clients send, gateway decrypts;  down = gateway encrypts, clients receive
#   sink pkts received vs client pkts sent = loss (UDP only; TCP has no loss story)
set -u
# sao-1 and sao-2 by management address. With SSHPASS set, ssh logs in with that
# password; without it, with your keys.
: "${SAO1:?set SAO1 to the management address of sao-1}"
S1="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO1"
: "${SAO2:?set SAO2 to the management address of sao-2}"
S2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO2"
CTRL=http://192.168.43.5:34100
TARGET=10.77.0.10:9001

ARM=$1; PROTO=$2; DIR=$3; SIZE=$4; N=$5; DUR=${6:-20}

lflags=""; sflags=""
[ "$PROTO" = udp ] && lflags="-udp -size $SIZE"
if [ "$DIR" = down ]; then lflags="$lflags -download"; sflags="-push -size $SIZE"; fi

# fresh sink per run so its final totals are this run's totals
$S2 "kill -INT \$(cat /tmp/sink.pid) 2>/dev/null; sleep 1;
     nohup /tmp/tsswarm serve -listen $TARGET $sflags > /tmp/sink.log 2>&1 & echo \$! > /tmp/sink.pid" >/dev/null 2>&1
sleep 2

# Gateway packet work. teraplane's own counters when it is the router; the stock
# arm has no teraplane, so fall back to the kernel's counters on the wire iface.
gwpkts() {
	$S1 'if [ -S /tmp/ps-rig/d0.sock ]; then
	       sudo /tmp/teractl -socket /tmp/ps-rig/d0.sock show counters 2>/dev/null |
	         awk "/^rx /{r=\$2} /^tx /{t=\$2} END{print r+0\" \"t+0}"
	     else
	       awk "/vlan.2043/{print \$3\" \"\$11}" /proc/net/dev
	     fi'
}

tag="m$RANDOM"
$S2 "nohup /tmp/tsswarm load -control $CTRL -n $N -prefix $tag -target $TARGET $lflags -duration ${DUR}s > /tmp/mx.log 2>&1 &"
sleep 8
read -r r1 t1 <<<"$(gwpkts)"
sleep 10
read -r r2 t2 <<<"$(gwpkts)"
sleep $((DUR - 10))
# The load writes its report after the last node finishes; with cross-DC ssh
# latency the fixed sleeps can land before that. Wait for the report itself.
for _ in $(seq 1 30); do
	$S2 "grep -aq aggregate /tmp/mx.log" && break
	sleep 2
done

agg=$($S2 "grep -a aggregate /tmp/mx.log" | grep -oE '[0-9.]+ Gbit' | awk '{print $1}')
kpps=$($S2 "grep -a aggregate /tmp/mx.log" | grep -oE '[0-9.]+ kpps' | awk '{print $1}')
sent=$($S2 "grep -a aggregate /tmp/mx.log" | grep -oE '[0-9]+ datagrams' | awk '{print $1}')
spreadv=$($S2 "grep -a 'per node' /tmp/mx.log" | grep -oE 'spread [0-9.]+x' | awk '{print $2}')

# stop the sink; its shutdown line carries this run's received totals
$S2 "kill -INT \$(cat /tmp/sink.pid) 2>/dev/null" >/dev/null 2>&1; sleep 1
recv=$($S2 "grep -a 'datagrams total' /tmp/sink.log" | grep -oE '[0-9]+ datagrams' | awk '{print $1}')

gw=$(awk -v a="$((r2-r1+t2-t1))" 'BEGIN{printf "%.2f", a/10/1e6}')
loss="-"
if [ "$PROTO" = udp ] && [ -n "${sent:-}" ] && [ -n "${recv:-}" ] && [ "${sent:-0}" -gt 0 ]; then
	if [ "$DIR" = up ]; then
		loss=$(awk -v s="$sent" -v r="$recv" 'BEGIN{printf "%.2f%%", 100*(s-r)/s}')
	else
		# down: the sink SENT, the clients received
		loss=$(awk -v s="$recv" -v r="$sent" 'BEGIN{if (s>0) printf "%.2f%%", 100*(s-r)/s; else print "-"}')
	fi
fi

printf "%-10s %-4s %-5s size=%-5s N=%-3s  %7s Gbit/s  client=%-9s sent=%-11s recv=%-11s loss=%-8s spread=%-6s gw=%s Mpps\n" \
	"$ARM" "$PROTO" "$DIR" "$SIZE" "$N" "${agg:-?}" "${kpps:--} kpps" "${sent:--}" "${recv:--}" "$loss" "${spreadv:--}" "$gw"
