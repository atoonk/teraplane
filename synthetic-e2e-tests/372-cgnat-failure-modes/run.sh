#!/usr/bin/env bash
# 372 — CGNAT attribution under failure: what breaks, and what must not.
#
# 369 to 371 exercise the box working. This one breaks things on purpose, because
# the promises that matter are the ones made about bad days:
#
#   * a collector that dies must cost counters, never forwarding
#   * a collector that comes back must be picked up without a restart, which is
#     the whole reason the sender re-dials lazily instead of giving up
#   * a commit storm under traffic must not disturb live blocks: releasing a
#     block whose sessions are running frees its ports back to the pool, where
#     another subscriber can be handed the same range, and then the log names
#     the wrong customer
#   * `clear nat sessions` must hand the blocks back AND say so, or the pool
#     stays claimed and the collector keeps attributing ranges nobody holds
#   * SIGKILL loses the buffered tail, and nothing else; the box that comes back
#     must not believe it still owns blocks from the process that died
#
#   sub 100.64.0.{10,11,12} ─ e372i teraplane e372w    pool 198.51.100.64/29
source "$(dirname "$0")/../lib/common.sh"
T=e372
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
COLLECTED="$RUNDIR/collected.txt"; : > "$COLLECTED"
SYSLOG_PORT=5572
IPFIX_PORT=4772
DEAD_PORT=5599   # nothing ever listens here

jget() {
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
blockslive() { jget "d.get('blocksLive', 0)" show nat logging; }
sendfail() { jget "sum(int(c.get('failed') or 0) for c in (d.get('collectors') or []))" show nat logging; }
sendok()   { jget "sum(int(c.get('sent') or 0) for c in (d.get('collectors') or []))" show nat logging; }
active()   { jget "d.get('sessActive', 0)" show nat; }
talk() {
    innns $T-subs bash -c "echo hi | timeout 2 nc -u -w1 -s $1 203.0.113.2 9999" >/dev/null 2>&1 || true
}
wire_ok() { # one packet must reach the receiver
    local cap="$RUNDIR/probe.pcap"
    capture $T-wan eth0 "udp port 9999" "$cap"
    talk 100.64.0.10
    sleep 0.5; stop_capture
    tcpdump -n -r "$cap" 2>/dev/null | grep -q "203.0.113.2.9999"
}

section "Topology"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
# .13 and .14 hold no blocks until the recovery section talks them, which is
# what gives that section a record it CAUSES rather than one it waits for.
for s in 10 11 12 13 14; do innns $T-subs ip addr add 100.64.0.$s/24 dev eth0; done
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

start_collector() {
    python3 "$(dirname "$0")/../369-cgnat-logging/collector.py" $SYSLOG_PORT $IPFIX_PORT "$COLLECTED" \
        >"$RUNDIR/collector.log" 2>&1 </dev/null &
    COLLECTOR_PID=$!
    _PIDS+=("$COLLECTOR_PID")
    sleep 0.5
}
start_collector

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
        block-idle-timeout 600;
    }
    timeouts { udp 300; icmp 60; }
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
talk 100.64.0.10; talk 100.64.0.11
sleep 1.5

section "a collector that dies costs counters, not forwarding"
kill "$COLLECTOR_PID" 2>/dev/null || true
wait "$COLLECTOR_PID" 2>/dev/null || true
sleep 0.5
before_fail=$(sendfail)
for i in 1 2 3; do talk 100.64.0.12; sleep 0.5; done
sleep 2
if wire_ok; then
    pass "forwarding continues with both collectors gone"
else
    fail "traffic stopped when the collector died: the export path is on the packet path"
fi
after_fail=$(sendfail)
info "send failures $before_fail -> $after_fail"
# A connected UDP socket only learns of a dead peer via ICMP on the NEXT write,
# and the loopback may or may not deliver it, so a rise here is expected but not
# guaranteed. What must be true is that nothing wedged.
if [ -n "$after_fail" ]; then
    pass "the collector state is still reportable with the collector gone"
else
    fail "show nat logging stopped answering after a collector died"
fi

section "a collector that comes back is picked up without a restart"
start_collector
before_ok=$(sendok)
# The sender re-dials lazily on the next send, throttled to udpRedialInterval
# (5s), so this needs two record-producing events more than that far apart.
#
# They must be events this lab CAUSES. .13 and .14 have never allocated, so
# talking them emits a PBADD each; .10 and .11 already hold blocks and emit
# nothing at all. Using those two worked only while the mis-paced interim walk
# was emitting ten restatements a second in the background, so this assertion
# was really watching the flood rather than the re-dial it names.
talk 100.64.0.13
sleep 8
talk 100.64.0.14
sleep 3
after_ok=$(sendok)
info "records sent $before_ok -> $after_ok"
if [ "${after_ok:-0}" -gt "${before_ok:-0}" ]; then
    pass "export resumed to the restarted collector, with no daemon restart"
else
    fail "the exporter never recovered after the collector came back"
fi

section "a commit storm under traffic does not disturb live blocks"
# The first review found a routine collector-address change releasing every live
# subscriber's blocks and clearing the in-use bits of running sessions, so a
# range could be handed to a second subscriber. This is that, repeatedly, while
# traffic flows.
live_before=$(blockslive)
grid_before=$(gridused)
info "before the storm: $live_before blocks live, $grid_before grid slots"
for i in 1 2 3 4 5; do
    cat >"$RUNDIR/commit$i.conf" <<EOF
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
        block-idle-timeout 600;
    }
    timeouts { udp $((300 + i)); icmp 60; }
    logging {
        interim-interval $((60 + i));
        collector 127.0.0.1 { format syslog; port $SYSLOG_PORT; }
        collector 127.0.0.1 { format ipfix;  port $IPFIX_PORT; }
    }
}
routing { table main { } }
EOF
    rc "$SOCK" config load "$RUNDIR/commit$i.conf" >/dev/null 2>&1
    rc "$SOCK" commit >/dev/null 2>&1
    talk 100.64.0.10
done
sleep 2
live_after=$(blockslive)
grid_after=$(gridused)
info "after five commits under traffic: $live_after blocks live, $grid_after grid slots"
if [ "${live_after:-0}" -ge "${live_before:-1}" ]; then
    pass "live blocks survived a commit storm"
else
    fail "blocks were released by an unrelated commit ($live_before -> $live_after): their ports go back to the pool while sessions still use them"
fi
if wire_ok; then
    pass "forwarding survived the commit storm"
else
    fail "forwarding broke during repeated commits"
fi

section "clear nat sessions hands the blocks back, and logs it"
before_pbdel=$(grep -c "^SYSLOG PBDEL" "$COLLECTED" 2>/dev/null | head -1)
grid_pre=$(gridused)
rc "$SOCK" clear nat sessions -all >/dev/null 2>&1
sleep 2
grid_post=$(gridused)
after_pbdel=$(grep -c "^SYSLOG PBDEL" "$COLLECTED" 2>/dev/null | head -1)
info "grid $grid_pre -> $grid_post, release records $before_pbdel -> $after_pbdel"
if [ "${grid_post:-99}" -lt "${grid_pre:-0}" ] || [ "${grid_pre:-0}" -eq 0 ]; then
    pass "clearing sessions returned the port blocks"
else
    fail "the grid is still $grid_post after a full clear; the hold-down sweep will never run on a drained box"
fi
if [ "${after_pbdel:-0}" -gt "${before_pbdel:-0}" ]; then
    pass "the releases were logged, so the collector does not keep attributing them"
else
    fail "blocks were released by clear but no release record arrived"
fi
if [ "$(active)" = "0" ]; then
    pass "the session table is empty"
else
    fail "sessions survived clear nat sessions"
fi

section "traffic works again after the clear"
if wire_ok; then
    pass "a subscriber is re-seated and forwards after a full clear"
else
    fail "forwarding is broken after clear nat sessions"
fi

section "SIGKILL: the tail is lost, and nothing else"
talk 100.64.0.11
TERAPLANE_PID="${LASTPID:-}"
if [ -z "$TERAPLANE_PID" ]; then
    info "could not find the daemon pid; skipping the SIGKILL section"
else
    kill -9 "$TERAPLANE_PID" 2>/dev/null || true
    sleep 1
    if kill -0 "$TERAPLANE_PID" 2>/dev/null; then
        fail "the daemon survived SIGKILL"
    else
        pass "the daemon died on SIGKILL, as it must"
    fi
    # A restart must come up with an empty pool, not with blocks it thinks it
    # still owns: block state lives in the process, so a restart is a clean slate
    # by construction, and this is the assertion that keeps it that way.
    start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane restart after SIGKILL"; finish; exit 1; }
    sleep 1
    g=$(gridused)
    if [ "${g:-99}" -eq 0 ]; then
        pass "the restarted daemon holds no blocks from the process that died"
    else
        fail "the restarted daemon reports $g grid slots claimed with no subscribers"
    fi
    if wire_ok; then
        pass "forwarding works after the restart"
    else
        fail "forwarding is broken after a SIGKILL restart"
    fi
fi

finish
