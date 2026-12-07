#!/usr/bin/env bash
# End-to-end for the middle-box NF: a routed service chain across three memif
# attachments, kernel-free, no static neighbors (all ARP).
#
#   gen(m0, 10.244.0.2) -> teraplane -[route 198.51.100.0/24 via NF]-> NF(m1, 10.244.1.2)
#        NF drops :6666, DNATs 198.51.100.10 -> 10.244.2.2, re-emits
#   -> teraplane routes to sink(m2, 10.244.2.2), which counts delivery.
#
# Usage: ./e2e.sh   (rootless)
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$REPO/bin"
RUN="$(mktemp -d /tmp/mbox-e2e.XXXXXX)"
M0="$RUN/m0.sock"; M1="$RUN/m1.sock"; M2="$RUN/m2.sock"
VIP=198.51.100.10
PASS=0; FAIL=0
ok()  { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
cleanup() { kill "${NF:-}" "${SINK:-}" "${TERAPLANE:-}" 2>/dev/null; rm -rf "$RUN"; }
trap cleanup EXIT INT TERM

echo "== build =="
( cd "$REPO" && go build -o "$BIN/teraplane" ./cmd/teraplane \
	&& go build -o "$BIN/teractl" ./cmd/teractl \
	&& go build -o "$BIN/memstack-loadgen" ./examples/memstack-loadgen \
	&& go build -o "$BIN/memstack-middlebox" ./examples/memstack-middlebox ) || exit 1

cat >"$RUN/teraplane.conf" <<EOF
system { hostname mbox-e2e; }
interfaces {
    m0 { driver memif; memif { socket $M0; id 0; role master; mode ethernet; ring-size 2048; } mac 02:fe:00:00:00:10; address 10.244.0.1/24; }
    m1 { driver memif; memif { socket $M1; id 0; role master; mode ethernet; ring-size 2048; } mac 02:fe:00:00:00:11; address 10.244.1.1/24; }
    m2 { driver memif; memif { socket $M2; id 0; role master; mode ethernet; ring-size 2048; } mac 02:fe:00:00:00:12; address 10.244.2.1/24; }
}
routing { table main { route 198.51.100.0/24 { next-hop 10.244.1.2; } } }
EOF
"$BIN/teraplane" -config "$RUN/teraplane.conf" -socket "$RUN/g.sock" -state-dir "$RUN/state" \
	-log-level error >"$RUN/teraplane.log" 2>&1 &
TERAPLANE=$!
for i in $(seq 1 40); do [ -S "$M0" ] && [ -S "$M1" ] && [ -S "$M2" ] && break; sleep 0.1; done
[ -S "$M2" ] && ok "daemon up, service prefix routed at the NF" || { bad "daemon start"; exit 1; }

"$BIN/memstack-middlebox" -socket "$M1" -addr 10.244.1.2/24 -gw 10.244.1.1 \
	-vip "$VIP" -backend 10.244.2.2 -block 6666 >"$RUN/nf.txt" 2>&1 &
NF=$!
"$BIN/memstack-loadgen" sink -socket "$M2" -addr 10.244.2.2/24 -gw 10.244.2.1 \
	-mode raw -duration 60s >"$RUN/sink.txt" 2>&1 &
SINK=$!
sleep 1.5
grep -q "NF up" "$RUN/nf.txt" && ok "NF attached + resolved its gateway by ARP" || bad "NF not up: $(cat "$RUN/nf.txt")"

# warm the chain (settles teraplane's ARP for NF and sink: the arp-pending frame)
"$BIN/memstack-loadgen" blast -socket "$M0" -addr 10.244.0.2/24 -gw 10.244.0.1 \
	-mode raw -dst "$VIP" -size 64 -duration 1s -pps 100000 >/dev/null 2>&1
sleep 0.5

echo "== allowed traffic: VIP -> DNAT -> sink =="
snap() { grep -oE "RX +[0-9]+" "$RUN/sink.txt" | tail -1 | grep -oE "[0-9]+"; }
S0=$(snap); S0=${S0:-0}
# Paced at 2 Mpps: each packet crosses the single-core graph TWICE (gen->NF,
# NF->sink), so chain capacity under unlimited offer is ~6.7 Mpps delivered;
# the correctness assertion runs well inside that.
OUT=$("$BIN/memstack-loadgen" blast -socket "$M0" -addr 10.244.0.2/24 -gw 10.244.0.1 \
	-mode raw -dst "$VIP" -size 64 -duration 3s -pps 2000000 2>/dev/null | tail -1)
echo "  gen: $OUT"
SENT=$(echo "$OUT" | grep -oE "TX [0-9]+" | grep -oE "[0-9]+")
sleep 1.5
S1=$(snap); S1=${S1:-0}
GOT=$((S1-S0))
echo "  sink delivered: $GOT of $SENT"
awk -v g="$GOT" -v s="$SENT" 'BEGIN{exit !(s>0 && g >= s*99/100)}' \
	&& ok "chain delivers (>=99% at a paced 2 Mpps through gen->teraplane->NF->teraplane->sink)" \
	|| bad "delivery $GOT/$SENT"
grep -qE "forwarded=[1-9]" "$RUN/nf.txt" && ok "NF forwarded counter climbed" || bad "NF forwarded stayed 0"

echo "== blocked traffic: scrubber rule drops :6666 =="
S2=$(snap)
OUT2=$("$BIN/memstack-loadgen" blast -socket "$M0" -addr 10.244.0.2/24 -gw 10.244.0.1 \
	-mode raw -dst "$VIP" -dport 6666 -size 64 -duration 2s -pps 2000000 2>/dev/null | tail -1)
SENT2=$(echo "$OUT2" | grep -oE "TX [0-9]+" | grep -oE "[0-9]+")
sleep 1.5
S3=$(snap)
echo "  gen sent $SENT2 to :6666; sink moved $((S3-S2))"
[ $((S3-S2)) -eq 0 ] && ok "sink saw none of the blocked traffic" || bad "blocked traffic leaked: $((S3-S2))"
DROPPED=$(grep -oE "dropped=[0-9]+" "$RUN/nf.txt" | tail -1 | grep -oE "[0-9]+")
awk -v d="$DROPPED" -v s="$SENT2" 'BEGIN{exit !(d >= s*90/100)}' \
	&& ok "NF dropped the blocked flow (dropped=$DROPPED)" || bad "NF dropped=$DROPPED of $SENT2"

echo "== the daemon learned all three endpoints by ARP =="
NEI=$("$BIN/teractl" -socket "$RUN/g.sock" show neighbors 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
for ip in 10.244.0.2 10.244.1.2 10.244.2.2; do
	echo "$NEI" | grep -q "$ip .*learned" && ok "$ip learned" || bad "$ip missing from neighbor table"
done

echo "== capacity probe (unpaced, informational: expect loss, 2x graph + NF per pkt) =="
S4=$(snap)
OUT3=$("$BIN/memstack-loadgen" blast -socket "$M0" -addr 10.244.0.2/24 -gw 10.244.0.1 \
	-mode raw -dst "$VIP" -size 64 -duration 3s 2>/dev/null | tail -1)
sleep 1.5
S5=$(snap)
echo "  offered: $OUT3"
awk -v d="$((S5-S4))" 'BEGIN{printf "  chain capacity: %.2f Mpps delivered end-to-end\n", d/3/1e6}'

kill "$NF" 2>/dev/null; wait "$NF" 2>/dev/null
grep -E "NF total" "$RUN/nf.txt" | tail -1 | sed 's/^/  /'
echo ""
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" = 0 ] || exit 1
