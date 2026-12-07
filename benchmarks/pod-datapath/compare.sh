#!/usr/bin/env bash
# Featureless four/five-way attachment comparison (E3, featureless floor). Same
# topology, same load, same graph decision; only the attachment mechanism
# changes:
#   afpacket       - teraplane, recvmmsg/sendmmsg (today's CNI)
#   afpacketmmap   - teraplane, mmap ring (reference: ring-vs-mmsg delta)
#   afxdp          - teraplane, AF_XDP generic/SKB mode on veth (hypothesis test)
#   ebpf-plain     - TCX bpf_redirect: in-kernel, still egresses the second veth
#   ebpf-peer      - TCX bpf_redirect_peer: in-kernel, skips the second veth
#
# Primary metric: cycles per DELIVERED packet (perf stat -a -e cycles / delivered),
# measured at matched offered-load points. Runs that are generator-limited
# (sent < offered) or loss-limited (recv < sent) are flagged; the metric is NOT
# treated as universally load-independent.
# Composition metric: the attachment/boundary/copy/userspace mega-split
# (perf record -a) at one mid-load point.
#
# Usage: sudo ./compare.sh              # 64B, sweep 100k/200k/300k/unlimited
#        sudo SIZE=1500 ./compare.sh
set -u
source "$(dirname "$0")/lib.sh"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
trap topo_down EXIT INT TERM

SIZE=${SIZE:-64}
DUR=${DUR:-16}
CAPTURE=${CAPTURE:-8}
PPS_SWEEP=${PPS_SWEEP:-"100k 200k 300k unlimited"}
ARMS=${ARMS:-"afpacket afpacketmmap afxdp ebpf-plain ebpf-peer"}
MEGA_AT=${MEGA_AT:-300k}
CSV="$OUTDIR/compare.csv"

echo "== build =="
build_all || exit 1
mkdir -p "$OUTDIR"
echo "arm,size,offered_pps,sent_pps,recv_pps,loss,dup,cycles,cyc_per_delivered_pkt,flags" >"$CSV"

as_num() { # 100k -> 100000 ; unlimited -> 0
	case "$1" in
		unlimited|0) echo 0;;
		*k) echo $(( ${1%k} * 1000 ));;
		*m) echo $(( ${1%m} * 1000000 ));;
		*) echo "$1";;
	esac
}

start_arm() { # arm
	case "$1" in
		afpacket)      start_teraplane_fwd afpacket 3;;
		afpacketmmap)  start_teraplane_fwd afpacketmmap 3;;
		afxdp)         start_teraplane_fwd afxdp 3;;
		ebpf-plain)    start_ebpf_fwd plain "$CT";;
		ebpf-peer)     start_ebpf_fwd peer "$CT";;
	esac
}
stop_arm() { kill "${TERAPLANE_PID:-}" "${FWD_PID:-}" 2>/dev/null; TERAPLANE_PID=""; FWD_PID=""; }

# detect change_type need once (reuse validate's logic, quietly)
CT=0
topo_up; static_neighbors
start_ebpf_fwd peer 0 >/dev/null 2>&1
ip netns exec pod-a ping -c2 -W1 "$B_IP" >/dev/null 2>&1 || CT=1
stop_arm; topo_down
echo "== change_type=$CT on $(uname -r) =="

measure() { # arm offered_label
	local arm=$1 lbl=$2 offered; offered=$(as_num "$2")
	local ppsarg="$offered"; [ "$offered" = 0 ] && ppsarg=0
	taskset -c 5 ip netns exec pod-b "$RCTL" traffic sink eth0 -duration "${DUR}s" >"$OUTDIR/sink.txt" 2>&1 &
	local sink=$!
	sleep 0.3
	taskset -c 1 ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps "$ppsarg" \
		-dst-ip "$B_IP" -src-ip "$A_IP" -dst-mac "$(mac_of vpa)" -flows 1024 -duration "${DUR}s" \
		>"$OUTDIR/gen.txt" 2>&1 &
	local gen=$!
	sleep 3
	perf stat -x, -a -e cycles -o "$OUTDIR/pstat.csv" -- sleep "$CAPTURE" 2>/dev/null
	wait "$gen" 2>/dev/null
	kill "$sink" 2>/dev/null; wait "$sink" 2>/dev/null

	local sent recv loss dup cyc spps rpps
	sent=$(grep -oE "\(([0-9.]+) Mpps" "$OUTDIR/gen.txt" | grep -oE "[0-9.]+" | tail -1)
	rpps=$(grep -oE "\(([0-9.]+) Mpps" "$OUTDIR/sink.txt" | grep -oE "[0-9.]+" | tail -1)
	loss=$(grep -oE "loss=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	dup=$(grep -oE "dup=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	cyc=$(grep -E "cycles" "$OUTDIR/pstat.csv" 2>/dev/null | head -1 | cut -d, -f1)
	sent=${sent:-0}; rpps=${rpps:-0}; loss=${loss:-0}; dup=${dup:-0}; cyc=${cyc:-0}
	# cyc / delivered-in-window ; delivered = rpps(Mpps)*1e6*CAPTURE
	local cpp="n/a"
	if [ "${rpps%.*}" != 0 ] || [ "${rpps}" != "0" ]; then
		cpp=$(awk -v c="$cyc" -v r="$rpps" -v w="$CAPTURE" 'BEGIN{d=r*1e6*w; if(d>0) printf "%.0f", c/d; else print "n/a"}')
	fi
	# flags
	local flags=""
	if [ "$offered" != 0 ]; then
		awk -v s="$sent" -v o="$offered" 'BEGIN{exit !(s*1e6 < o*0.95)}' && flags="gen-limited"
	else
		flags="gen-ceiling"
	fi
	awk -v r="$rpps" -v s="$sent" 'BEGIN{exit !(r < s*0.98)}' && flags="${flags:+$flags,}loss-limited"
	[ -z "$flags" ] && flags="clean"
	printf "  %-13s offered=%-9s sent=%.3f recv=%.3f Mpps  loss=%s dup=%s  cyc/pkt=%s  [%s]\n" \
		"$arm" "$lbl" "$sent" "$rpps" "$loss" "$dup" "$cpp" "$flags"
	echo "$arm,$SIZE,$lbl,$sent,$rpps,$loss,$dup,$cyc,$cpp,$flags" >>"$CSV"
}

mega() { # arm  -> perf record mega-split at MEGA_AT
	local arm=$1
	taskset -c 5 ip netns exec pod-b "$RCTL" traffic sink eth0 -duration "${DUR}s" >/dev/null 2>&1 &
	local sink=$!; sleep 0.3
	taskset -c 1 ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps "$(as_num "$MEGA_AT")" \
		-dst-ip "$B_IP" -src-ip "$A_IP" -dst-mac "$(mac_of vpa)" -flows 1024 -duration "${DUR}s" >/dev/null 2>&1 &
	local gen=$!; sleep 3
	perf record -a -F 997 -g -o "$OUTDIR/perf-$arm.data" -- sleep "$CAPTURE" 2>/dev/null
	wait "$gen" 2>/dev/null; kill "$sink" 2>/dev/null; wait "$sink" 2>/dev/null
	echo "  -- $arm mega-split (whole system, offered=$MEGA_AT) --"
	perf script -i "$OUTDIR/perf-$arm.data" 2>/dev/null | "$FLAME/stackcollapse-perf.pl" 2>/dev/null \
		| python3 "$REPO/scripts/classify-cycles.py" --mega | sed 's/^/    /'
}

for arm in $ARMS; do
	echo ""
	echo "=== arm: $arm ==="
	topo_up
	start_arm "$arm" || { echo "start failed"; topo_down; continue; }
	# warm (arp/neigh, pools)
	ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps 50k -dst-ip "$B_IP" -src-ip "$A_IP" \
		-dst-mac "$(mac_of vpa)" -duration 1s >/dev/null 2>&1
	for pps in $PPS_SWEEP; do measure "$arm" "$pps"; done
	mega "$arm"
	stop_arm
	topo_down
done

echo ""
echo "== CSV: $CSV =="
if command -v column >/dev/null 2>&1; then column -t -s, "$CSV"; else sed 's/,/\t/g' "$CSV"; fi
