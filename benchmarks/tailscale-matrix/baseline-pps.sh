#!/usr/bin/env bash
# baseline-pps.sh: the no-tunnel reference rows, teractl traffic gen/sink.
#
#   wire    gen sao-2 -> sink sao-1, nothing in between: what the wire+afpacket
#           path itself carries.
#   kernel  gen sao-2 -> sao-1 Linux kernel routes it back -> sink sao-2.
#   teraplane    same shape through teraplane instead of the kernel.
#
# All unpaced (blast): the sink's received rate IS the forwarder's ceiling at
# that packet size, generator-limited rows excepted.
set -u
# sao-1 and sao-2 by management address. With SSHPASS set, ssh logs in with that
# password; without it, with your keys.
: "${SAO1:?set SAO1 to the management address of sao-1}"
S1="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO1"
: "${SAO2:?set SAO2 to the management address of sao-2}"
S2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 ubuntu@$SAO2"
DUR=${DUR:-12}

run_gen() { # host-cmd dstmac dstip size workers
	$S2 "sudo /tmp/teractl traffic gen vlan.2043 -dst-mac $1 -dst-ip $2 -src-ip 192.168.43.2 -size $3 -workers $4 -flows 1024 -duration ${DUR}s -json 2>/dev/null" \
		| jq -r '"gen  \(.mpps) Mpps  \(.gbps) Gbps"' 2>/dev/null
}

row() { # label sinkhost(S1|S2) dstmac dstip size
	local label=$1 sh=$2 mac=$3 dip=$4 size=$5
	local sinkcmd="sudo /tmp/teractl traffic sink vlan.2043 -duration $((DUR + 6))s -json 2>/dev/null"
	local out
	if [ "$sh" = S1 ]; then
		$S1 "$sinkcmd" > /tmp/ps-rig/bsink.json 2>/dev/null &
	else
		$S2 "$sinkcmd" > /tmp/ps-rig/bsink.json 2>/dev/null &
	fi
	local sinkpid=$!
	sleep 2
	out=$(run_gen "$mac" "$dip" "$size" 8)
	wait "$sinkpid" 2>/dev/null
	local recv
	recv=$(jq -r '"\(.mpps) Mpps  \(.gbps) Gbps  loss=\(.loss)"' /tmp/ps-rig/bsink.json 2>/dev/null)
	printf "%-8s size=%-5s %-30s -> sink %s\n" "$label" "$size" "${out:-gen ?}" "${recv:-?}"
}

MAC1=$($S1 "cat /sys/class/net/vlan.2043/address")     # sao-1 kernel/vlan MAC
MACT=$($S1 "cat /sys/class/net/tsm0/address 2>/dev/null || true")  # teraplane's macvlan

echo "== wire (no forwarder): sao-2 -> sao-1 sink =="
for s in 148 1200; do row wire S1 "$MAC1" 192.168.43.1 $s; done

echo "== kernel-routed: sao-2 -> sao-1 kernel -> back -> sao-2 sink =="
$S1 "sudo sysctl -qw net.ipv4.ip_forward=1; sudo ip route replace 10.77.0.0/24 via 192.168.43.2 dev vlan.2043"
for s in 148 1200; do row kernel S2 "$MAC1" 10.77.0.10 $s; done

echo "== teraplane-routed: sao-2 -> teraplane -> back -> sao-2 sink =="
if [ -n "$MACT" ]; then
	for s in 148 1200; do row teraplane S2 "$MACT" 10.77.0.10 $s; done
else
	echo "   (teraplane not running; start it first)"
fi
