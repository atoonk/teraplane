#!/usr/bin/env bash
# 54 — the built-in traffic generator + sink (`teractl traffic gen|sink`), a
# daemon-independent load tool. Over a clean veth the sink must receive what the generator
# sent, account for every frame with zero loss/dup/reorder, and report accurate byte and
# rate figures. This is the tool an operator uses to load-test a DUT and to trust its own
# measurements, so its self-consistency is what we validate here (the veth path is
# lossless even at hundreds of kpps, so loss/dup/reorder are asserted to be zero — the
# accounting's clean baseline).
#
#   vethg (traffic gen) <=== veth pair ===> veths (traffic sink)   [both in root ns]
source "$(dirname "$0")/../lib/common.sh"
T=e54
G=${T}g; S=${T}s

section "Topology (a bare veth pair, no daemon needed)"
ip link del "$G" 2>/dev/null
ip link add "$G" type veth peer name "$S"; _LINK+=("$G")
ethtool -K "$G" tx off rx off >/dev/null 2>&1; ethtool -K "$S" tx off rx off >/dev/null 2>&1
ip link set "$G" up; ip link set "$S" up
SMAC=$(cat /sys/class/net/$S/address)
info "sink MAC = $SMAC"

# run a sink for the window, a generator inside it; parse both JSON reports.
# sets SENT RECV LOSS DUP REORDER.
SENT=0; RECV=0; LOSS=0; DUP=0; REORDER=0; RBYTES=0; ASECS=0
run_pair() { # <pps> <size> <flows>
	"$TERACTL" -json traffic sink "$S" -duration 5s >"$RUNDIR/sink.json" 2>/dev/null & local sp=$!; _PIDS+=("$sp")
	sleep 0.7
	"$TERACTL" -json traffic gen "$G" -pps "$1" -duration 3s -size "$2" -flows "$3" -dst-mac "$SMAC" >"$RUNDIR/gen.json" 2>/dev/null
	wait "$sp" 2>/dev/null
	local j="import json"
	SENT=$(python3 -c "$j;print(json.load(open('$RUNDIR/gen.json')).get('sentPackets',0))" 2>/dev/null)
	RECV=$(python3 -c "$j;print(json.load(open('$RUNDIR/sink.json')).get('recvPackets',0))" 2>/dev/null)
	LOSS=$(python3 -c "$j;print(json.load(open('$RUNDIR/sink.json')).get('loss',0))" 2>/dev/null)
	DUP=$(python3 -c "$j;print(json.load(open('$RUNDIR/sink.json')).get('dup',0))" 2>/dev/null)
	REORDER=$(python3 -c "$j;print(json.load(open('$RUNDIR/sink.json')).get('reorder',0))" 2>/dev/null)
	RBYTES=$(python3 -c "$j;print(json.load(open('$RUNDIR/sink.json')).get('recvBytes',0))" 2>/dev/null)
	ASECS=$(python3 -c "$j;print(json.load(open('$RUNDIR/sink.json')).get('activeSeconds',0))" 2>/dev/null)
}

section "clean link: the sink accounts for what the generator sent"
run_pair 2000 200 8
info "sent=$SENT recv=$RECV loss=$LOSS dup=$DUP reorder=$REORDER recvBytes=$RBYTES active=${ASECS}s"
[ "${SENT:-0}" -ge 5000 ] && pass "the generator sent ~pps×duration frames ($SENT for pps=2000, 3s)" || fail "generator sent too few ($SENT)"
d=$(( ${SENT:-0} - ${RECV:-0} )); [ "$d" -lt 0 ] && d=$(( -d ))
[ "${RECV:-0}" -gt 0 ] && [ "$d" -le $(( SENT/100 + 8 )) ] && pass "the sink received essentially all of them (Δ=$d)" || fail "sink/gen mismatch (sent=$SENT recv=$RECV)"
[ "${LOSS:-1}" -eq 0 ] && pass "loss accounting is 0 on a clean link" || fail "unexpected loss=$LOSS on a clean link"
[ "${DUP:-1}" -eq 0 ] && pass "dup accounting is 0 on a clean link" || fail "unexpected dup=$DUP"
[ "${REORDER:-1}" -eq 0 ] && pass "reorder accounting is 0 on a clean link" || fail "unexpected reorder=$REORDER"

section "byte and rate accounting are self-consistent"
# recvBytes should ~= recvPackets * frame-size (200); allow the few stray frames' slack
exp=$(( ${RECV:-0} * 200 ))
lo=$(( exp - exp/50 - 400 )); hi=$(( exp + exp/50 + 400 ))
[ "${RBYTES:-0}" -ge "$lo" ] && [ "${RBYTES:-0}" -le "$hi" ] && pass "recvBytes ≈ recvPackets × 200 ($RBYTES vs ~$exp)" || fail "byte accounting off ($RBYTES vs ~$exp)"
# the active window is a couple of seconds for a 3s run
awk "BEGIN{exit !(${ASECS:-0} >= 1.5 && ${ASECS:-0} <= 4.0)}" && pass "the sink's active window (~${ASECS}s) matches the 3s run" || fail "implausible active window (${ASECS}s)"

section "a different frame size / flow count still accounts cleanly"
run_pair 3000 500 64
info "sent=$SENT recv=$RECV loss=$LOSS dup=$DUP reorder=$REORDER"
d=$(( ${SENT:-0} - ${RECV:-0} )); [ "$d" -lt 0 ] && d=$(( -d ))
[ "${RECV:-0}" -gt 0 ] && [ "$d" -le $(( SENT/100 + 8 )) ] && pass "500-byte / 64-flow run also fully accounted (Δ=$d)" || fail "mismatch at size=500 flows=64 (sent=$SENT recv=$RECV)"
[ "${LOSS:-1}" -eq 0 ] && [ "${DUP:-1}" -eq 0 ] && [ "${REORDER:-1}" -eq 0 ] && pass "loss/dup/reorder all 0 across 64 flows" || fail "anomaly across 64 flows (loss=$LOSS dup=$DUP reorder=$REORDER)"

finish
