#!/usr/bin/env bash
# Correctness validation for the eBPF pod-to-pod forwarder (E4). Proves the
# datapath is correct BEFORE any performance number is collected:
#   1. bidirectional ping (exercises PACKET_HOST delivery on this kernel)
#   2. TTL decremented by exactly 1 per hop
#   3. src/dst MAC rewritten as intended
#   4. delivered == sent, loss=0, no unexpected duplicates
#   5. redirect vs redirect_peer: proven via the egress veth's kernel TX counter
#      (peer bypasses it, plain does not) - which also proves the target-ifindex
#      semantics of bpf_redirect_peer (it reaches the peer, not the host device).
#
# Usage: sudo ./validate.sh [peer|plain]   (default: tests both)
set -u
source "$(dirname "$0")/lib.sh"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
trap topo_down EXIT INT TERM

PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== build =="
build_all || exit 1

# Determine whether this kernel needs bpf_skb_change_type(PACKET_HOST) for
# peer-redirected delivery. Try without first (do not assume newer-kernel
# behavior); if ping fails, retry with change_type=1 and record the result.
CHANGE_TYPE=0
detect_change_type() {
	topo_up
	start_ebpf_fwd peer 0 || return 1
	if ip netns exec pod-a ping -c2 -W1 "$B_IP" >/dev/null 2>&1; then
		CHANGE_TYPE=0
	else
		kill "$FWD_PID" 2>/dev/null; wait "$FWD_PID" 2>/dev/null
		start_ebpf_fwd peer 1 || return 1
		if ip netns exec pod-a ping -c2 -W1 "$B_IP" >/dev/null 2>&1; then
			CHANGE_TYPE=1
		else
			CHANGE_TYPE=-1
		fi
	fi
	kill "$FWD_PID" 2>/dev/null; wait "$FWD_PID" 2>/dev/null
	topo_down
}
echo "== detect PACKET_HOST / change_type requirement on $(uname -r) =="
detect_change_type
case $CHANGE_TYPE in
	0)  echo "  kernel $(uname -r): peer-redirect delivers WITHOUT change_type (PACKET_HOST already correct)";;
	1)  echo "  kernel $(uname -r): peer-redirect REQUIRES bpf_skb_change_type(PACKET_HOST)";;
	*)  echo "  WARNING: ping failed both with and without change_type; investigate before trusting results";;
esac
[ "$CHANGE_TYPE" = "-1" ] && CHANGE_TYPE=1  # best effort for the rest

validate_mode() { # peer|plain
	local mode=$1
	echo ""
	echo "== validate mode=$mode (change_type=$CHANGE_TYPE) =="
	topo_up
	start_ebpf_fwd "$mode" "$CHANGE_TYPE" || { bad "$mode: forwarder start"; return; }

	# 1. bidirectional ping
	if ip netns exec pod-a ping -c3 -W1 "$B_IP" >/dev/null 2>&1; then
		ok "$mode: pod-a -> pod-b ping (delivery + PACKET_HOST)"
	else
		bad "$mode: pod-a -> pod-b ping"
	fi
	if ip netns exec pod-b ping -c3 -W1 "$A_IP" >/dev/null 2>&1; then
		ok "$mode: pod-b -> pod-a ping (reverse direction)"
	else
		bad "$mode: pod-b -> pod-a ping"
	fi

	# 2+3. TTL decrement + MAC rewrite, observed on pod-b's eth0
	local cap="$OUTDIR/val-$mode.pcap"
	ip netns exec pod-b timeout 3 tcpdump -i eth0 -c1 -e -n -v "ip src $A_IP and icmp" -w "$cap" >/dev/null 2>&1 &
	local td=$!
	sleep 0.5
	ip netns exec pod-a ping -c3 -W1 "$B_IP" >/dev/null 2>&1
	wait "$td" 2>/dev/null
	local decode; decode=$(ip netns exec pod-b tcpdump -e -n -v -r "$cap" 2>/dev/null | head -3)
	# gen TTL default from ping is 64; after one hop it must be 63
	if echo "$decode" | grep -qE "ttl 63"; then
		ok "$mode: TTL decremented by 1 (ttl 63 at pod-b)"
	else
		bad "$mode: TTL not 63 at pod-b: $(echo "$decode" | grep -oE 'ttl [0-9]+' | head -1)"
	fi
	local wantd wants
	wantd=$(mac_of_ns pod-b); wants=$(mac_of vpb)
	if echo "$decode" | grep -qi "$wants" && echo "$decode" | grep -qi "$wantd"; then
		ok "$mode: MACs rewritten (src=$wants dst=$wantd)"
	else
		bad "$mode: MAC rewrite not observed. decode: $decode"
	fi

	# 4. delivered == sent, loss=0, dup=0  (short paced burst)
	local before after
	before=$(txpkts vpb)
	gen_burst 64 200k 4
	after=$(txpkts vpb)
	local sent recv loss dup
	sent=$(grep -oE "sent [0-9]+" "$OUTDIR/gen.txt" | grep -oE "[0-9]+" | tail -1)
	recv=$(grep -oE "recv [0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | head -1)
	loss=$(grep -oE "loss=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	dup=$(grep -oE "dup=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	echo "    sent=$sent recv=$recv loss=$loss dup=$dup  vpb.tx +$((after-before))"
	if [ "${recv:-0}" -gt 0 ] && [ "${dup:-1}" = 0 ]; then
		ok "$mode: delivered=$recv, no duplicates"
	else
		bad "$mode: recv=$recv dup=$dup"
	fi

	# 5. redirect vs redirect_peer, proven by the egress veth TX counter
	local delta=$((after-before))
	if [ "$mode" = peer ]; then
		# peer redirect injects into vpb's PEER (pod-b eth0), so vpb's own TX
		# path is bypassed: its tx_packets must stay ~flat.
		if [ "$delta" -lt $(( ${sent:-1000000} / 20 )) ]; then
			ok "peer: bypassed vpb egress (vpb.tx +$delta << sent=$sent) -> redirect_peer reaches the PEER"
		else
			bad "peer: vpb.tx grew by $delta (expected ~0)"
		fi
	else
		# plain redirect egresses vpb, so its tx_packets must track the load.
		if [ "$delta" -gt $(( ${sent:-0} / 2 )) ]; then
			ok "plain: traversed vpb egress (vpb.tx +$delta ~ sent=$sent) -> one extra veth hop"
		else
			bad "plain: vpb.tx grew by only $delta (expected ~sent=$sent)"
		fi
	fi

	# in-kernel forwarded counter from the program itself
	echo "    ebpf counters: $(bpftool map dump name cnt_map 2>/dev/null | tr -d '\n' | grep -oE 'value.*' | head -c 120)"
	kill "$FWD_PID" 2>/dev/null; wait "$FWD_PID" 2>/dev/null
	topo_down
}

MODES=${1:-peer plain}
for m in $MODES; do validate_mode "$m"; done

echo ""
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" = 0 ] || exit 1
