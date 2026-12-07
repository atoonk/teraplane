#!/usr/bin/env bash
# 371 — CGNAT under sustained churn: does the box still work after a while?
#
# 369 proves a record is true and 370 proves exhaustion is reported and
# reclaimed. Neither runs for long. This one does the thing an operator actually
# does, which is leave it running: subscribers arrive, work, and leave, over and
# over, on a pool far too small to hold them all at once.
#
# The failure it exists to catch is accumulation. Every departure leaves a
# session, a mapping, a subscriber record and a port block behind for the
# reclaim path to pick up, and every one of those is somewhere state can leak. A
# leak of one slot per cycle is invisible in a five-second test and fatal in a
# month. Here it shows up as a grid that climbs, a subscriber slab that never
# shrinks, or refusals that appear only after the box has been up a while.
#
#   sub 100.64.0.0/24 (16 rotating hosts) ─ e371i teraplane e371w
#      pool 198.51.100.64/29, 128-port blocks, 10s hold-down, 10s udp
#
# What it pins:
#   * after many rotations the grid is back near where it started
#   * the subscriber slab tracks the working set, not the total ever seen
#   * no refusal is ever recorded: the pool is big enough, provided it recycles
#   * forwarding still works at the end, from a host that has churned throughout
#   * attribution records keep flowing the whole time, with none dropped
source "$(dirname "$0")/../lib/common.sh"
T=e371
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
COLLECTED="$RUNDIR/collected.txt"; : > "$COLLECTED"
SYSLOG_PORT=5571
IPFIX_PORT=4771

jget() { # jq-free field read: jget <show args...> -- <python expr on d>
    local expr="$1"; shift
    rc "$SOCK" -json "$@" 2>/dev/null | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    print($expr)
except Exception:
    print('')
" 2>/dev/null
}
gridused() { jget "sum(int(x.get('blocksUsed') or 0) for x in ((d.get('sessions') or {}).get('pools') or []))" show nat; }
# `total` is the real count. The `subscribers` array is capped at
# natSessionsDefaultLimit = 100 by the API, so len() silently plateaus at 100
# and a soak asserting on it cannot see a subscriber leak at all.
subs()     { jget "d.get('total', 0)" show nat subscribers; }
active()   { jget "d.get('sessActive', 0)" show nat; }
errtotal() { jget "sum(int(e.get('count') or 0) for e in d)" show nat errors; }
# FLAT, not nested. `teractl -json show nat logging` prints api.NATLogging;
# the nested {buffer:{...}} shape is the runner's internal NATLogState and never
# reaches the CLI. Reading d['buffer']['dropped'] returned 0 unconditionally, so
# the "no attribution record was dropped" assertion below was vacuous from the
# day it was written.
logdrop()  { jget "d.get('dropped', 0)" show nat logging; }
logdroprec() { jget "d.get('droppedRecords', 0)" show nat logging; }
logsent()  { jget "sum(int(c.get('sent') or 0) for c in (d.get('collectors') or []))" show nat logging; }

section "Topology"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
for s in $(seq 10 25); do innns $T-subs ip addr add 100.64.0.$s/24 dev eth0; done
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

python3 "$(dirname "$0")/../369-cgnat-logging/collector.py" $SYSLOG_PORT $IPFIX_PORT "$COLLECTED" \
    >"$RUNDIR/collector.log" 2>&1 </dev/null &
_PIDS+=("$!")
sleep 0.5

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs {
        from 100.64.0.0/24;
        pool public;
        port-block-size 128;
        block-idle-timeout 10;
    }
    timeouts { udp 10; icmp 10; tcp-closed 10; }
    logging {
        interim-interval 60;
        collector 127.0.0.1 { format syslog; port $SYSLOG_PORT; }
        collector 127.0.0.1 { format ipfix;  port $IPFIX_PORT; }
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-subs ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "baseline"
base_grid=$(gridused); base_subs=$(subs); base_err=$(errtotal)
info "grid $base_grid, subscribers $base_subs, refusals $base_err"

section "sustained churn"
# Eight rotations of a 4-host working set through 16 identities, with an idle
# gap between rotations long enough for the hold-down to run. If anything is
# accumulating, the numbers at the end will say so.
ROTATIONS=8
peak_grid=0
for r in $(seq 1 $ROTATIONS); do
    lo=$(( 10 + (r % 4) * 4 ))
    for s in $(seq $lo $((lo + 3))); do
        [ "$s" -gt 25 ] && continue
        innns $T-subs bash -c "echo r$r | timeout 2 nc -u -w1 -s 100.64.0.$s 203.0.113.2 9999" \
            >/dev/null 2>&1 || true
    done
    g=$(gridused)
    [ "${g:-0}" -gt "$peak_grid" ] && peak_grid=$g
    sleep 4
done
info "peak grid during churn: $peak_grid slots"
if [ "${peak_grid:-0}" -gt 0 ]; then
    pass "churn allocated blocks ($peak_grid slots at peak)"
else
    fail "no blocks were allocated at all; the scenario exercised nothing"
fi

section "the box comes back down"
# Everything is idle now. The hold-down is 10s and the udp timeout is 10s, so
# well inside this window; reclaim runs on the control plane, so no traffic is
# needed to drive it.
deadline=$(( $(date +%s) + 60 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    [ "$(gridused)" = "$base_grid" ] && break
    sleep 3
done
end_grid=$(gridused); end_subs=$(subs); end_act=$(active)
info "after idling: grid $end_grid (was $base_grid, peaked $peak_grid), subscribers $end_subs, sessions $end_act"
if [ "${end_grid:-99}" -le "${base_grid:-0}" ]; then
    pass "the grid returned to its baseline after $ROTATIONS rotations"
else
    fail "the grid is $end_grid against a $base_grid baseline: state accumulated across churn"
fi
if [ "${end_act:-99}" -eq 0 ]; then
    pass "every session expired"
else
    fail "$end_act sessions are still live long past their timeout"
fi
# The subscriber slab, asserted rather than merely printed. Sixteen identities
# churned through this pool; if their records are not reclaimed the count stays
# high, and both control-plane walks are sized by that watermark forever.
if [ "${end_subs:-99}" -le "${base_subs:-0}" ]; then
    pass "subscriber records were reclaimed (back to $end_subs)"
else
    fail "$end_subs subscriber records remain against a $base_subs baseline: a leak"
fi

section "no subscriber was ever refused"
end_err=$(errtotal)
if [ "${end_err:-1}" -eq "${base_err:-0}" ]; then
    pass "no refusals across the whole run"
else
    fail "$((end_err - base_err)) refusals appeared during churn on a pool that recycles"
fi

section "attribution kept flowing, and lost nothing"
sent=$(logsent); dropped=$(logdrop); droprec=$(logdroprec)
info "records sent $sent, dropped $dropped (of which attribution records: $droprec)"
if [ "${sent:-0}" -gt 0 ]; then
    pass "records reached the collectors throughout"
else
    fail "no attribution records were sent during the whole run"
fi
# Read from the FLAT api.NATLogging, which is what the CLI actually prints. The
# nested form this used to read is the runner's internal type and always came
# back 0, so this assertion passed without ever looking at anything.
if [ "${dropped:-1}" -eq 0 ]; then
    pass "no attribution record was dropped"
else
    fail "$dropped records were dropped: a gap in attribution"
fi
# The half that is a permanent hole, called out separately: a refusal drop is
# bounded by the half-shard reservation, an attribution drop is not recoverable.
if [ "${droprec:-1}" -eq 0 ]; then
    pass "no port-block record was lost to a full buffer"
else
    fail "$droprec attribution records were lost: those blocks never close"
fi
pbadd=$(grep -c "^SYSLOG PBADD" "$COLLECTED" 2>/dev/null | head -1)
pbdel=$(grep -c "^SYSLOG PBDEL" "$COLLECTED" 2>/dev/null | head -1)
info "collector decoded $pbadd allocations and $pbdel releases"
if [ "${pbdel:-0}" -gt 0 ]; then
    pass "releases were logged as blocks came back, so the collector tracks reality"
else
    fail "blocks were reclaimed but no release record arrived; the collector's view drifts"
fi

section "forwarding still works at the end"
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP"
innns $T-subs bash -c 'echo final | timeout 2 nc -u -w1 -s 100.64.0.10 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 0.5; stop_capture
if tcpdump -n -r "$CAP" 2>/dev/null | grep -q "203.0.113.2.9999"; then
    pass "a host that churned throughout still forwards"
else
    fail "forwarding is broken after sustained churn"
fi

finish
