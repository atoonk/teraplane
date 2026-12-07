#!/usr/bin/env bash
# selftest.sh: check find-rate.sh against a path whose limit we chose.
#
# The search was verified on real hardware for two of its three outcomes
# (lossless to the top of the range, and generator-bound), but the third and
# most important one, a genuine knee, could not be produced on the lab box: the
# veth carried 2.6 Mpps without dropping, tc cannot touch either end of a
# teractl pair (the generator bypasses the egress qdisc; the sink's socket is
# tapped before the ingress hook), and a sink starved to a quarter of a core
# still absorbed 1 Mpps.
#
# So the path is modelled instead. Two stub commands stand in for the generator
# and the sink and implement a known knee, which makes the answer checkable to
# the precision the search claims. This also runs in seconds, needs no root and
# no NIC, and pins the bisection against future edits.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

KNEE=700000       # the modelled path drops anything above this
GEN_CEILING=1200000  # the modelled generator cannot offer more than this
SECS=1

# The generator stub records the rate it was asked for and reports what it could
# actually produce, capped at its own ceiling.
cat >"$TMP/gen.sh" <<EOF
#!/usr/bin/env bash
pps=\$1
echo "\$pps" > "$TMP/rate"
sent=\$(awk -v p="\$pps" -v c=$GEN_CEILING -v s=$SECS 'BEGIN{printf "%.0f", (p<c?p:c)*s}')
printf '{"sentPackets":%s,"seconds":%s}\n' "\$sent" "$SECS"
EOF

# The sink stub starts before the generator, so it waits for the rate to be
# written, then reports what the modelled path would have delivered.
cat >"$TMP/sink.sh" <<EOF
#!/usr/bin/env bash
sleep 2
pps=\$(cat "$TMP/rate" 2>/dev/null || echo 0)
offered=\$(awk -v p="\$pps" -v c=$GEN_CEILING 'BEGIN{print (p<c?p:c)}')
awk -v o="\$offered" -v k=$KNEE -v s=$SECS 'BEGIN {
  delivered = (o < k ? o : k) * s
  loss = (o > k ? (o - k) * s : 0)
  printf "{\"recvPackets\":%.0f,\"corrupt\":0,\"loss\":%.0f}\n", delivered, loss
}'
EOF
chmod +x "$TMP/gen.sh" "$TMP/sink.sh"

fail=0
check() { # name expected_low expected_high actual
	local name=$1 lo=$2 hi=$3 got=$4
	if awk -v g="$got" -v l="$lo" -v h="$hi" 'BEGIN{exit !(g >= l && g <= h)}'; then
		printf "PASS  %-34s %s\n" "$name" "$got"
	else
		printf "FAIL  %-34s got %s, want %s..%s\n" "$name" "$got" "$lo" "$hi"
		fail=1
	fi
}

run() { # extra args -> prints the whole output
	"$HERE/find-rate.sh" \
		--sink "$TMP/sink.sh -json" \
		--gen  "$TMP/gen.sh {PPS} -json" \
		--settle 1 "$@" 2>/dev/null
}

echo "== find-rate.sh selftest (modelled knee at $KNEE pps, generator ceiling $GEN_CEILING) =="
echo

# 1. A real knee, comfortably inside both the search range and the generator's
#    reach. This is the case real hardware would not produce.
out=$(run --max 1000000 --precision 4)
ndr=$(sed -n 's/^NDR = \([0-9]*\) pps.*/\1/p' <<<"$out")
check "finds a real knee" $((KNEE * 96 / 100)) "$KNEE" "${ndr:-0}"
grep -q "GENERATOR-BOUND" <<<"$out" && { echo "FAIL  knee wrongly reported generator-bound"; fail=1; }

# 2. The range top is above the generator's ceiling AND above the knee. The
#    ceiling check must not stop the search, and the answer must still be the
#    knee, not the generator's ceiling.
out=$(run --max 2000000 --precision 4)
ndr=$(sed -n 's/^NDR = \([0-9]*\) pps.*/\1/p' <<<"$out")
check "knee found below a gen ceiling" $((KNEE * 96 / 100)) "$KNEE" "${ndr:-0}"

# 3. Nothing to find: the whole range is under the knee.
out=$(run --max 500000 --precision 4)
grep -q "NDR >= 500000 pps" <<<"$out" \
	&& printf "PASS  %-34s reports the range is lossless\n" "lossless range" \
	|| { echo "FAIL  lossless range not reported"; echo "$out"; fail=1; }

# 4. Loss tolerance moves the answer: allowing 10% loss admits rates above the
#    knee, so the reported NDR must rise above it.
out=$(run --max 1000000 --precision 4 --tolerance 10)
ndr=$(sed -n 's/^NDR = \([0-9]*\) pps.*/\1/p' <<<"$out")
check "tolerance admits rates past knee" $((KNEE + 1)) 1000000 "${ndr:-0}"

echo
if [ "$fail" = 0 ]; then echo "selftest: all checks passed"; else echo "selftest: FAILURES"; fi
exit $fail
