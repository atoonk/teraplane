#!/usr/bin/env bash
# find-rate.sh: binary-search the highest offered rate a path carries without
# dropping (the no-drop rate, RFC 2544's NDR).
#
# Why this exists: every sweep in this repo is a fixed ladder run at whatever
# the generator happens to produce, so the answer comes back as "somewhere
# between these two rungs" and a bimodal path reads differently on every run.
# An NDR is a single number, it is reproducible, and it is what network
# equipment is actually specified by.
#
# The generator and sink are given as whole commands, so the same driver works
# for a local veth, two namespaces, or a sink on another machine over ssh. Both
# must be teractl traffic commands with -json.
#
#   ./find-rate.sh \
#     --sink 'sudo teractl traffic sink vethB -json -duration 14s' \
#     --gen  'sudo teractl traffic gen vethA -json -pps {PPS} -size 128 -duration 10s' \
#     --max 4m
#
# {PPS} in the generator command is replaced with the rate being tried.
#
# Two rules the search depends on, both checked:
#   - The sink must outlive the generator, and start first. It counts a gap from
#     sequence 0, so a sink that joins late reports the packets it missed as
#     loss and every rate looks lossy.
#   - A rate the generator could not actually produce says nothing about the
#     path. Those probes are called gen-limited and never counted as a pass.
set -euo pipefail

SINK_CMD=""; GEN_CMD=""
MAX_RATE="10m"; MIN_RATE="0"
PRECISION=2      # stop once the bracket is this % wide
TOLERANCE=0      # loss % at or below this still counts as no-drop
GEN_TOLERANCE=5  # how far short of the asked-for rate the generator may fall
REPEAT=1         # trials per rate; every one must pass
SETTLE=2         # seconds between starting the sink and the generator
CSV=""

die() { echo "find-rate: $*" >&2; exit 1; }

# as_pps turns 1500 / 1.5k / 2m / 1g into an integer packets/sec.
as_pps() {
	local v=${1,,} mult=1
	case $v in
		*k) mult=1000;      v=${v%k} ;;
		*m) mult=1000000;   v=${v%m} ;;
		*g) mult=1000000000; v=${v%g} ;;
	esac
	awk -v v="$v" -v m="$mult" 'BEGIN{printf "%.0f", v*m}'
}

while [ $# -gt 0 ]; do
	case $1 in
		--sink)      SINK_CMD=$2; shift 2 ;;
		--gen)       GEN_CMD=$2;  shift 2 ;;
		--max)       MAX_RATE=$2; shift 2 ;;
		--min)       MIN_RATE=$2; shift 2 ;;
		--precision) PRECISION=$2; shift 2 ;;
		--tolerance) TOLERANCE=$2; shift 2 ;;
		--gen-tolerance) GEN_TOLERANCE=$2; shift 2 ;;
		--repeat)    REPEAT=$2;   shift 2 ;;
		--settle)    SETTLE=$2;   shift 2 ;;
		--csv)       CSV=$2;      shift 2 ;;
		-h|--help)   sed -n '2,32p' "$0"; exit 0 ;;
		*)           die "unknown option $1" ;;
	esac
done

[ -n "$SINK_CMD" ] || die "--sink is required"
[ -n "$GEN_CMD" ]  || die "--gen is required"
[[ $GEN_CMD == *"{PPS}"* ]] || die "--gen must contain {PPS}, the rate to try"
[[ $GEN_CMD == *-json* ]]   || die "--gen must include -json"
[[ $SINK_CMD == *-json* ]]  || die "--sink must include -json"
command -v jq >/dev/null || die "jq is required"

HI=$(as_pps "$MAX_RATE"); LO=$(as_pps "$MIN_RATE")
[ "$HI" -gt "$LO" ] || die "--max must exceed --min"

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
[ -n "$CSV" ] && [ ! -f "$CSV" ] && echo "pps,trial,achievedPps,sentPackets,recvPackets,loss,lossPct,latencyP99Ns,verdict" >"$CSV"

# probe runs one trial at $1 pps and echoes "verdict lossPct sent recv loss p99".
# verdict is clean, lossy, or gen-limited.
probe() {
	local pps=$1
	local gen=${GEN_CMD//\{PPS\}/$pps}

	eval "$SINK_CMD" >"$TMP/sink.json" 2>"$TMP/sink.err" &
	local sink_pid=$!
	sleep "$SETTLE"
	if ! kill -0 "$sink_pid" 2>/dev/null; then
		echo "sink exited before the generator started:" >&2
		cat "$TMP/sink.err" >&2
		die "sink command failed"
	fi

	eval "$gen" >"$TMP/gen.json" 2>"$TMP/gen.err" || { cat "$TMP/gen.err" >&2; die "generator failed"; }
	wait "$sink_pid" 2>/dev/null || true

	jq -e . "$TMP/gen.json"  >/dev/null 2>&1 || { cat "$TMP/gen.err" >&2; die "generator produced no JSON"; }
	jq -e . "$TMP/sink.json" >/dev/null 2>&1 || { cat "$TMP/sink.err" >&2; die "sink produced no JSON"; }

	local sent secs recv corrupt loss p99
	sent=$(jq -r '.sentPackets'   "$TMP/gen.json")
	secs=$(jq -r '.seconds'       "$TMP/gen.json")
	recv=$(jq -r '.recvPackets'   "$TMP/sink.json")
	corrupt=$(jq -r '.corrupt'    "$TMP/sink.json")
	loss=$(jq -r '.loss'          "$TMP/sink.json")
	p99=$(jq -r '.latency.p99Ns // ""' "$TMP/sink.json")

	awk -v sent="$sent" -v secs="$secs" -v recv="$recv" -v corrupt="$corrupt" \
	    -v loss="$loss" -v pps="$pps" -v tol="$TOLERANCE" -v gtol="$GEN_TOLERANCE" -v p99="$p99" '
	BEGIN {
		delivered = recv - corrupt
		lossPct = (loss + delivered > 0) ? 100 * loss / (loss + delivered) : 0
		achieved = (secs > 0) ? sent / secs : 0
		# A generator that fell short of the rate it was asked for has not
		# tested the path at that rate; the shortfall is its own.
		if (achieved < pps * (1 - gtol/100)) verdict = "gen-limited"
		else if (lossPct > tol)              verdict = "lossy"
		else                                 verdict = "clean"
		printf "%s %.4f %d %d %d %s %.0f\n", verdict, lossPct, sent, delivered, loss, (p99 == "" ? "-" : p99), achieved
	}'
}

# probe_all runs REPEAT trials and echoes ONLY "<verdict> <achievedPps>".
# Everything human goes to stderr, because the caller captures this and a stray
# progress line makes every comparison fail. (It did: the first search walked
# its bracket all the way down to 11 pps because no probe could ever compare
# equal to "clean".) The achieved rate rides back on stdout for the same reason
# in reverse: this runs in a command substitution, so a variable set in here
# never reaches the caller.
#
# The worst trial is the one reported: a rate that drops one run in three is not
# a no-drop rate.
probe_all() {
	local pps=$1 worst="clean" line i last=0
	local verdict lossPct sent recv loss p99 achieved
	for ((i = 1; i <= REPEAT; i++)); do
		line=$(probe "$pps")
		read -r verdict lossPct sent recv loss p99 achieved <<<"$line"
		printf "    %9d pps  trial %d/%d  got=%-9s recv=%-10s loss=%-8s %6.3f%%  [%s]\n" \
			"$pps" "$i" "$REPEAT" "$achieved" "$recv" "$loss" "$lossPct" "$verdict" >&2
		[ -n "$CSV" ] && echo "$pps,$i,$achieved,$sent,$recv,$loss,$lossPct,$p99,$verdict" >>"$CSV"
		# gen-limited outranks lossy: if the generator never produced the rate,
		# nothing about the path was measured, and saying "lossy" would blame it
		# for the load generator's shortfall.
		case $verdict in
			gen-limited) worst=gen-limited ;;
			lossy)       [ "$worst" = clean ] && worst=lossy ;;
		esac
		last=$achieved
		sleep 1
	done
	echo "$worst $last"
}

echo "== no-drop-rate search =="
echo "   bracket ${LO}..${HI} pps, precision ${PRECISION}%, tolerance ${TOLERANCE}% loss, ${REPEAT} trial(s) per rate"
echo

# Check the ceiling first. Three outcomes, and they mean different things:
# clean means there is no knee inside the range at all, gen-limited means the
# load generator cannot even offer --max so nothing above its own ceiling can be
# tested, and lossy means there is a real knee to search for.
echo "  ceiling check:"
GEN_BOUND=0
read -r verdict achieved <<<"$(probe_all "$HI")"
case $verdict in
	clean)
		echo
		echo "NDR >= $HI pps: the top of the search range is lossless."
		echo "The path is not the limit here. Raise --max, or the rig is what is capping this."
		exit 0
		;;
	gen-limited)
		echo
		echo "The generator could not offer $HI pps; it reached about $achieved pps."
		echo "Searching below that, and nothing above it can be tested from this host."
		HI=$achieved
		# Everything above the generator's own ceiling is untestable from here,
		# so whatever the search settles on is a floor, not the path's limit.
		GEN_BOUND=1
		;;
esac

echo
echo "  searching:"
BEST=$LO
while :; do
	span=$(awk -v h="$HI" -v l="$LO" 'BEGIN{printf "%.4f", (h-l)*100/h}')
	done_yet=$(awk -v s="$span" -v p="$PRECISION" 'BEGIN{print (s <= p) ? 1 : 0}')
	[ "$done_yet" = 1 ] && break
	MID=$(( (LO + HI) / 2 ))
	[ "$MID" -le "$LO" ] && break
	read -r verdict achieved <<<"$(probe_all "$MID")"
	case $verdict in
		clean)       LO=$MID; BEST=$MID ;;
		gen-limited) HI=$MID; GEN_BOUND=1 ;;
		*)           HI=$MID; GEN_BOUND=0 ;;
	esac
done

echo
if [ "$BEST" -eq 0 ]; then
	echo "NDR < $HI pps and no clean rate was found in the bracket."
	echo "Lower --max, or raise --tolerance if some loss is acceptable for this test."
elif [ "$GEN_BOUND" = 1 ]; then
	awk -v b="$BEST" 'BEGIN{printf "NDR >= %d pps (%.3f Mpps), GENERATOR-BOUND\n", b, b/1e6}'
	echo "Every rate above this one was capped by the load generator, not by loss, so this"
	echo "is a floor on the path and not its limit. Drive it with more generator queues"
	echo "(-queues on an AF_XDP fleet, -workers on afpacket) or from more hosts."
else
	awk -v b="$BEST" 'BEGIN{printf "NDR = %d pps (%.3f Mpps)\n", b, b/1e6}'
	echo "Highest offered rate carried with loss at or below ${TOLERANCE}%, over ${REPEAT} trial(s)."
fi
if [ -n "$CSV" ]; then
	echo "probes written to $CSV"
fi
# Exit deliberately, not on whatever the last conditional happened to return: a
# successful search that was run without --csv used to exit 1, which any caller
# testing the status would have read as a failed run.
exit 0
