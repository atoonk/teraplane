#!/usr/bin/env bash
# The Flannel question: how much does AF_PACKET-over-veth cost versus the kernel
# forwarding the same two pod veths in place (a cni0-style Linux bridge, all in
# kernel, no userspace)? Measures three forwarders back-to-back in ONE run, so
# generator/sink/perf/pinning are identical and the delta is airtight:
#
#   bridge     - Flannel same-node: both pods on one /24, host veths in a Linux
#                bridge, kernel L2-forwards. Never leaves the kernel.
#   afpacket   - teraplane taps the veths via AF_PACKET (today's Teraplane CNI).
#   ebpf-peer  - TCX bpf_redirect_peer (the in-kernel lower bound).
#
# Primary metric: cycles per DELIVERED packet (perf stat -a -e cycles / delivered)
# at matched offered load. Whole-system; gen+sink are identical across arms, so
# the cross-arm delta is forwarder-dominated (not perfectly isolated: scheduling,
# softirq, cache, idle differ too). Generator/loss-limited points are flagged.
#
# Usage: sudo ./bridge.sh
set -u
source "$(dirname "$0")/lib.sh"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
trap topo_down EXIT INT TERM

SIZE=${SIZE:-64}
DUR=${DUR:-12}
CAPTURE=${CAPTURE:-6}
PPS_SWEEP=${PPS_SWEEP:-"100k 200k 300k"}
CSV="$OUTDIR/bridge.csv"

echo "== build =="
build_all || exit 1
mkdir -p "$OUTDIR"
echo "arm,size,offered_pps,sent_pps,recv_pps,loss,dup,cycles,cyc_per_delivered_pkt,flags" >"$CSV"
as_num() { case "$1" in unlimited|0) echo 0;; *k) echo $(( ${1%k} * 1000 ));; *m) echo $(( ${1%m} * 1000000 ));; *) echo "$1";; esac; }
stop_arm() { kill "${TERAPLANE_PID:-}" "${FWD_PID:-}" 2>/dev/null; TERAPLANE_PID=""; FWD_PID=""; }

# one measurement window at a given offered load. Uses GEN_DSTIP + GEN_DSTMAC set
# by whichever topology is up.
measure() { # arm label
	local arm=$1 lbl=$2 offered; offered=$(as_num "$2")
	taskset -c 5 ip netns exec pod-b "$RCTL" traffic sink eth0 -duration "${DUR}s" >"$OUTDIR/sink.txt" 2>&1 &
	local sink=$!
	sleep 0.3
	taskset -c 1 ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps "$offered" \
		-dst-ip "$GEN_DSTIP" -src-ip "$A_IP" -dst-mac "$GEN_DSTMAC" -flows 1024 -duration "${DUR}s" \
		>"$OUTDIR/gen.txt" 2>&1 &
	local gen=$!
	sleep 3
	perf stat -x, -a -e cycles -o "$OUTDIR/pstat.csv" -- sleep "$CAPTURE" 2>/dev/null
	wait "$gen" 2>/dev/null
	kill "$sink" 2>/dev/null; wait "$sink" 2>/dev/null

	local sent rpps loss dup cyc
	sent=$(grep -oE "\(([0-9.]+) Mpps" "$OUTDIR/gen.txt" | grep -oE "[0-9.]+" | tail -1)
	rpps=$(grep -oE "\(([0-9.]+) Mpps" "$OUTDIR/sink.txt" | grep -oE "[0-9.]+" | tail -1)
	loss=$(grep -oE "loss=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	dup=$(grep -oE "dup=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	cyc=$(grep -E "cycles" "$OUTDIR/pstat.csv" 2>/dev/null | head -1 | cut -d, -f1)
	sent=${sent:-0}; rpps=${rpps:-0}; loss=${loss:-0}; dup=${dup:-0}; cyc=${cyc:-0}
	local cpp="n/a"
	awk -v r="$rpps" 'BEGIN{exit !(r>0)}' && \
		cpp=$(awk -v c="$cyc" -v r="$rpps" -v w="$CAPTURE" 'BEGIN{printf "%.0f", c/(r*1e6*w)}')
	local flags=""
	awk -v s="$sent" -v o="$offered" 'BEGIN{exit !(s*1e6 < o*0.95)}' && flags="gen-limited"
	awk -v r="$rpps" -v s="$sent" 'BEGIN{exit !(r < s*0.98)}' && flags="${flags:+$flags,}loss-limited"
	[ -z "$flags" ] && flags="clean"
	printf "  %-10s offered=%-6s sent=%.3f recv=%.3f Mpps loss=%s dup=%s cyc/pkt=%s [%s]\n" \
		"$arm" "$lbl" "$sent" "$rpps" "$loss" "$dup" "$cpp" "$flags"
	echo "$arm,$SIZE,$lbl,$sent,$rpps,$loss,$dup,$cyc,$cpp,$flags" >>"$CSV"
}

sweep() { for p in $PPS_SWEEP; do measure "$1" "$p"; done; }

# --- arm 1: kernel bridge (Flannel same-node) ---
echo ""; echo "=== bridge (Flannel same-node: cni0-style Linux bridge, all kernel) ==="
topo_up_bridge
GEN_DSTIP=10.244.0.3; GEN_DSTMAC=$(mac_of_ns pod-b)
ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps 50k -dst-ip "$GEN_DSTIP" \
	-src-ip "$A_IP" -dst-mac "$GEN_DSTMAC" -duration 1s >/dev/null 2>&1
sweep bridge
topo_down

# --- arm 2: afpacket (Teraplane today) ---
echo ""; echo "=== afpacket (teraplane taps the veths via AF_PACKET) ==="
topo_up
GEN_DSTIP=$B_IP; GEN_DSTMAC=$(mac_of vpa)
start_teraplane_fwd afpacket 3 || { echo "teraplane start failed"; topo_down; }
ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps 50k -dst-ip "$GEN_DSTIP" \
	-src-ip "$A_IP" -dst-mac "$GEN_DSTMAC" -duration 1s >/dev/null 2>&1
sweep afpacket
stop_arm; topo_down

# --- arm 3: ebpf-peer (in-kernel lower bound) ---
echo ""; echo "=== ebpf-peer (TCX bpf_redirect_peer: in-kernel lower bound) ==="
topo_up
GEN_DSTIP=$B_IP; GEN_DSTMAC=$(mac_of vpa)
CT=0
start_ebpf_fwd peer 0 >/dev/null 2>&1
ip netns exec pod-a ping -c2 -W1 "$B_IP" >/dev/null 2>&1 || { stop_arm; start_ebpf_fwd peer 1 >/dev/null 2>&1; CT=1; }
ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps 50k -dst-ip "$GEN_DSTIP" \
	-src-ip "$A_IP" -dst-mac "$GEN_DSTMAC" -duration 1s >/dev/null 2>&1
sweep ebpf-peer
stop_arm; topo_down

echo ""
echo "== summary (cyc/delivered-pkt at matched offered load; deltas are forwarder-dominated) =="
sed 's/,/\t/g' "$CSV"
echo ""
echo "-- delta at 300k (afpacket - bridge = the AF_PACKET-over-veth tax vs kernel forwarding) --"
awk -F, '$3=="300k"{v[$1]=$9} END{
  if (v["afpacket"] && v["bridge"]) printf "  afpacket %s  -  bridge %s  =  %d cyc/pkt\n", v["afpacket"], v["bridge"], v["afpacket"]-v["bridge"];
  if (v["afpacket"] && v["ebpf-peer"]) printf "  afpacket %s  -  ebpf-peer %s  =  %d cyc/pkt\n", v["afpacket"], v["ebpf-peer"], v["afpacket"]-v["ebpf-peer"];
  if (v["bridge"] && v["ebpf-peer"]) printf "  bridge %s  -  ebpf-peer %s  =  %d cyc/pkt (kernel bridge vs tight eBPF)\n", v["bridge"], v["ebpf-peer"], v["bridge"]-v["ebpf-peer"];
}' "$CSV"
