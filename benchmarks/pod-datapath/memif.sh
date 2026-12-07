#!/usr/bin/env bash
# The memif fast-tier measurement: how much of the ~12,600 cyc/pkt veth
# attachment tax does a cooperating shared-memory transport recover, while
# keeping the userspace feature graph?
#
#   pod-a (memif slave)          teraplane (memif master, 1 core)      pod-b (memif slave)
#    traffic gen --m0.sock--> m0 10.244.0.1/24  m1 10.244.1.1/24 --m1.sock--> traffic sink
#
# This models the CNF fast tier (the Multus dual-interface pattern: a pod that
# runs a userspace dataplane and memifs into the node's forwarder). It does NOT
# model an ordinary unmodified pod; that is the point of the two-tier story.
#
# Methodology notes (differ from the veth arms):
#  - BOTH ends change (gen and sink speak memif), so this is an end-to-end path
#    comparison against the afpacket path, not an isolated forwarder swap. That
#    matches the real product choice.
#  - memif BUSY-POLLS: at throttled load, cyc/delivered-pkt counts idle spinning
#    and is an upper bound. The robust numbers are the pps ceiling, the
#    forwarder-core cycles at saturation, and the mega-split composition.
#
# Usage: sudo ./memif.sh          (root only for perf; the datapath is rootless)
set -u
source "$(dirname "$0")/lib.sh"
trap topo_down EXIT INT TERM

SIZE=${SIZE:-64}
DUR=${DUR:-12}
CAPTURE=${CAPTURE:-6}
GEN_CORE=${GEN_CORE:-1}
FWD_CORE=${FWD_CORE:-3}
SINK_CORE=${SINK_CORE:-5}
PPS_SWEEP=${PPS_SWEEP:-"100k 200k 300k"}
CSV="$OUTDIR/memif.csv"

M0="$OUTDIR/m0.sock"; M1="$OUTDIR/m1.sock"
M0MAC=02:fe:00:00:00:10
M1MAC=02:fe:00:00:00:11
SINKMAC=02:fe:00:00:00:b2   # pod-b's "MAC": static neighbor target for 10.244.1.2
GENMAC=02:fe:00:00:00:a2

as_num() { case "$1" in unlimited|0) echo 0;; *k) echo $(( ${1%k} * 1000 ));; *m) echo $(( ${1%m} * 1000000 ));; *) echo "$1";; esac; }

echo "== build =="
build_all || exit 1
mkdir -p "$OUTDIR"
echo "arm,size,offered_pps,sent_pps,recv_pps,loss,dup,cycles,cyc_per_delivered_pkt,flags" >"$CSV"

start_teraplane_memif() {
	rm -f "$M0" "$M1"
	cat >"$OUTDIR/teraplane-memif.conf" <<EOF
system { hostname memrig; }
interfaces {
    m0 { driver memif; memif { socket $M0; id 0; role master; mode ethernet; ring-size 2048; } mac $M0MAC; address 10.244.0.1/24; }
    m1 { driver memif; memif { socket $M1; id 0; role master; mode ethernet; ring-size 2048; } mac $M1MAC; address 10.244.1.1/24; }
}
routing { table main { } neighbor 10.244.1.2 $SINKMAC; neighbor 10.244.0.2 $GENMAC; }
EOF
	taskset -c "$FWD_CORE" "$TERAPLANE" -config "$OUTDIR/teraplane-memif.conf" -socket "$OUTDIR/g.sock" \
		-state-dir "$OUTDIR/state" -log-level info >"$OUTDIR/teraplane.log" 2>&1 &
	TERAPLANE_PID=$!
	local i
	for i in $(seq 1 60); do [ -S "$M0" ] && [ -S "$M1" ] && return 0; sleep 0.1; done
	echo "teraplane memif masters did not come up"; cat "$OUTDIR/teraplane.log"; return 1
}

run_window() { # label offered(0=unlimited) -> fills gen.txt/sink.txt, perf stat whole-system + fwd-core
	local lbl=$1 offered=$2
	taskset -c "$SINK_CORE" "$RCTL" traffic sink m1 -backend memif -socket "$M1" -id 0 \
		-duration "${DUR}s" >"$OUTDIR/sink.txt" 2>&1 &
	local sink=$!
	sleep 0.5
	taskset -c "$GEN_CORE" "$RCTL" traffic gen m0 -backend memif -socket "$M0" -id 0 \
		-size "$SIZE" -pps "$offered" -dst-mac "$M0MAC" \
		-dst-ip 10.244.1.2 -src-ip 10.244.0.2 -flows 1024 -duration "${DUR}s" \
		>"$OUTDIR/gen.txt" 2>&1 &
	local gen=$!
	sleep 3
	perf stat -x, -a -e cycles -o "$OUTDIR/pstat.csv" -- sleep "$CAPTURE" 2>/dev/null &
	local pall=$!
	perf stat -x, -C "$FWD_CORE" -e cycles -o "$OUTDIR/pstat-fwd.csv" -- sleep "$CAPTURE" 2>/dev/null
	wait "$pall" 2>/dev/null
	wait "$gen" 2>/dev/null
	kill "$sink" 2>/dev/null; wait "$sink" 2>/dev/null
}

parse_window() { # arm label offered -> print + csv; sets RPPS
	local arm=$1 lbl=$2 offered=$3
	local sent rpps loss dup cyc fcyc
	sent=$(grep -oE "\(([0-9.]+) Mpps" "$OUTDIR/gen.txt" | grep -oE "[0-9.]+" | tail -1)
	rpps=$(grep -oE "\(([0-9.]+) Mpps" "$OUTDIR/sink.txt" | grep -oE "[0-9.]+" | tail -1)
	loss=$(grep -oE "loss=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	dup=$(grep -oE "dup=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
	cyc=$(grep -E "cycles" "$OUTDIR/pstat.csv" 2>/dev/null | head -1 | cut -d, -f1)
	fcyc=$(grep -E "cycles" "$OUTDIR/pstat-fwd.csv" 2>/dev/null | head -1 | cut -d, -f1)
	sent=${sent:-0}; rpps=${rpps:-0}; loss=${loss:-0}; dup=${dup:-0}; cyc=${cyc:-0}; fcyc=${fcyc:-0}
	local cpp="n/a" fcpp="n/a"
	awk -v r="$rpps" 'BEGIN{exit !(r>0)}' && {
		cpp=$(awk -v c="$cyc" -v r="$rpps" -v w="$CAPTURE" 'BEGIN{printf "%.0f", c/(r*1e6*w)}')
		fcpp=$(awk -v c="$fcyc" -v r="$rpps" -v w="$CAPTURE" 'BEGIN{printf "%.0f", c/(r*1e6*w)}')
	}
	local flags=""
	if [ "$offered" != 0 ]; then
		awk -v s="$sent" -v o="$offered" 'BEGIN{exit !(s*1e6 < o*0.95)}' && flags="gen-limited"
	else
		flags="gen-ceiling"
	fi
	awk -v r="$rpps" -v s="$sent" 'BEGIN{exit !(r < s*0.98)}' && flags="${flags:+$flags,}loss-limited"
	[ -z "$flags" ] && flags="clean"
	printf "  %-8s offered=%-9s sent=%.3f recv=%.3f Mpps loss=%s dup=%s cyc/pkt=%s fwd-core-cyc/pkt=%s [%s]\n" \
		"memif" "$lbl" "$sent" "$rpps" "$loss" "$dup" "$cpp" "$fcpp" "$flags"
	echo "memif,$SIZE,$lbl,$sent,$rpps,$loss,$dup,$cyc,$cpp,$flags" >>"$CSV"
	RPPS=$rpps
}

echo "== start teraplane (2 memif masters, pinned core $FWD_CORE) =="
start_teraplane_memif || exit 1
sleep 0.5

# Warm the path: the first frame through a fresh adjacency drops arp-pending
# while the static neighbor resolves (a cold-start artifact, verified via
# `show counters`: drop arp-pending 256 on run 1, zero after). Same discipline
# as the veth rig: warm, then measure steady state.
"$RCTL" traffic gen m0 -backend memif -socket "$M0" -id 0 -size "$SIZE" -pps 50000 \
	-dst-mac "$M0MAC" -dst-ip 10.244.1.2 -src-ip 10.244.0.2 -duration 1s >/dev/null 2>&1
sleep 0.3

echo ""
echo "== correctness first: paced 200k window, expect loss=0 dup=0, delivery == sent =="
run_window correctness 200000
sent=$(grep -oE "sent [0-9]+" "$OUTDIR/gen.txt" | grep -oE "[0-9]+" | tail -1)
recv=$(grep -oE "recv [0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | head -1)
loss=$(grep -oE "loss=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
dup=$(grep -oE "dup=[0-9]+" "$OUTDIR/sink.txt" | grep -oE "[0-9]+" | tail -1)
echo "  sent=$sent recv=$recv loss=$loss dup=$dup"
if [ "${loss:-1}" = 0 ] && [ "${dup:-1}" = 0 ] && [ "${recv:-0}" -gt 0 ]; then
	echo "  CORRECT: zero loss, zero dup over shared memory"
else
	echo "  FAILED correctness; not collecting performance numbers"; exit 1
fi

echo ""
echo "== pps ceiling (unlimited offer; the veth arms were gen-walled at ~0.4 Mpps) =="
run_window unlimited 0
parse_window memif unlimited 0

echo ""
echo "== matched-load continuity points (busy-poll caveat: these are upper bounds) =="
for p in $PPS_SWEEP; do
	run_window "$p" "$(as_num "$p")"
	parse_window memif "$p" "$(as_num "$p")"
done

if [ "$(id -u)" = 0 ]; then
	echo ""
	echo "== mega-split at saturation (forwarder core $FWD_CORE; expect ~0% kernel copy/syscall/skb) =="
	taskset -c "$SINK_CORE" "$RCTL" traffic sink m1 -backend memif -socket "$M1" -id 0 -duration "${DUR}s" >/dev/null 2>&1 &
	sink=$!
	sleep 0.5
	taskset -c "$GEN_CORE" "$RCTL" traffic gen m0 -backend memif -socket "$M0" -id 0 \
		-size "$SIZE" -pps 0 -dst-mac "$M0MAC" -dst-ip 10.244.1.2 -src-ip 10.244.0.2 \
		-flows 1024 -duration "${DUR}s" >/dev/null 2>&1 &
	gen=$!
	sleep 3
	perf record -a -F 997 -g -o "$OUTDIR/perf-memif.data" -- sleep "$CAPTURE" 2>/dev/null
	wait "$gen" 2>/dev/null; kill "$sink" 2>/dev/null; wait "$sink" 2>/dev/null
	perf script -i "$OUTDIR/perf-memif.data" --cpu="$FWD_CORE" 2>/dev/null \
		| "$FLAME/stackcollapse-perf.pl" 2>/dev/null | python3 "$REPO/scripts/classify-cycles.py" --mega
else
	echo "(skipping perf mega-split: not root)"
fi

kill "${TERAPLANE_PID:-}" 2>/dev/null; TERAPLANE_PID=""
echo ""
echo "== CSV: $CSV =="
sed 's/,/\t/g' "$CSV"
