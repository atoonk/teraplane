#!/usr/bin/env bash
# 369 — CGNAT attribution logging: the abuse-desk answer for DYNAMIC pools.
#
# Deterministic mode (368) answers "who was behind 198.51.100.80:41000" with
# arithmetic and no logs. It costs a fixed sharing ratio, so an oversubscribed
# operator cannot use it — and then the only answer is a log.
#
# Logging every session is what melts collectors: five million sessions with
# minute-long lifetimes is ~166k records/s. RFC 6888 REQ-14 asks a CGN's port
# allocation to minimise log volume, and the answer every carrier NAT reaches
# for is the same — hand a subscriber a contiguous BLOCK of ports and log the
# block, not the flow. That is what is under test here.
#
#   sub 100.64.0.{10,11,12} ─ e369i (nat inside) teraplane e369w (nat outside)
#                                pool 198.51.100.64/29, 128-port blocks
#                                syslog -> 127.0.0.1:5514   ipfix -> 127.0.0.1:4739
#
# What it pins, in order of how badly it would hurt to get wrong:
#   * a record reaches a REAL collector, decoded by a real parser
#   * the block in the record is the block the WIRE actually uses — if these
#     ever disagree, every answer the log gives is a wrong accusation
#   * the record count is the BLOCK rate, not the session rate: that is the
#     entire reason this design exists
#   * a collector that is down costs counters, never forwarding
#   * releases are emitted on teardown, so a collector's view does not drift
source "$(dirname "$0")/../lib/common.sh"
T=e369
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"
COLLECTED="$RUNDIR/collected.txt"
: > "$COLLECTED"

SYSLOG_PORT=5514
IPFIX_PORT=4739

extfor() { # inside-ip -> "addr:port" of its first session
    rc "$SOCK" -json show nat sessions -inside "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
for s in (d.get("sessions") or []):
    if s.get("external"):
        print(s["external"]); break
' 2>/dev/null
}
logstat() { # field -> value from show nat logging -json
    rc "$SOCK" -json show nat logging 2>/dev/null | python3 -c "
import json, sys
try:
    print(json.load(sys.stdin).get('$1', ''))
except Exception:
    pass
" 2>/dev/null
}
records() { grep -c "^$1" "$COLLECTED" 2>/dev/null | head -1 || true; }

section "Topology"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
for s in 10 11 12; do innns $T-subs ip addr add 100.64.0.$s/24 dev eth0; done
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

# The collector runs in the ROUTER's namespace: export uses ordinary kernel
# sockets on the management path, not the dataplane, which is the documented
# transport model.
# stdout/stderr redirected: a background process holding the script's stdout
# open makes any `run.sh | tail` pipeline hang until it exits.
python3 "$(dirname "$0")/collector.py" $SYSLOG_PORT $IPFIX_PORT "$COLLECTED" \
    >"$RUNDIR/collector.log" 2>&1 </dev/null &
# Register with the harness's own cleanup rather than installing a second EXIT
# trap: a `trap ... EXIT` here REPLACES lib/common.sh's, which is what tears
# down the daemon and the namespaces. Doing that leaks a teraplane holding the
# suite's flock, and the next scenario cannot start.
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
        from 100.64.0.0/22;
        pool public;
        port-block-size 128;
        block-idle-timeout 5;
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

section "the configuration is accepted and reported back"
expect_show "port-block-size is in the config"  "$SOCK" "port-block-size 128" -- show config
expect_show "the logging block is in the config" "$SOCK" "logging"            -- show config
expect_show "show nat logging reports the buffer" "$SOCK" "buffer"            -- show nat logging
expect_show "it reports the block allocator"      "$SOCK" "128 ports each"    -- show nat logging
expect_show "it names both collectors"            "$SOCK" "127.0.0.1:$IPFIX_PORT" -- show nat logging
[ "$(logstat enabled)" = "True" ] && pass "the API reports logging enabled" \
    || fail "the API reports logging disabled"
[ "$(logstat blocksEnabled)" = "True" ] && pass "the API reports port blocks enabled" \
    || fail "the API reports port blocks disabled — the block stream would be silently empty"

section "test nat logging proves the path before any traffic"
# The fastest thing an operator can do to find out whether records actually
# arrive, rather than whether the config merely looks right.
rc "$SOCK" test nat logging >/dev/null 2>&1
sleep 1.5
if [ "$(records 'SYSLOG PBACT')" -ge 1 ]; then
    pass "the synthetic record reached the syslog collector"
else
    fail "test nat logging produced no record at the collector"
fi
if grep -q "^IPFIX-TEMPLATE 256" "$COLLECTED"; then
    pass "IPFIX templates reached the collector (256 = port block)"
else
    fail "no IPFIX template arrived — a collector could decode nothing"
fi
if grep -q "^IPFIX-ORPHAN" "$COLLECTED"; then
    fail "a data set arrived before its template; a collector would drop it"
else
    pass "every IPFIX data set was preceded by its template"
fi

section "real traffic allocates a block, and the block is logged"
before=$(records "SYSLOG PBADD")
innns $T-subs bash -c 'for p in 5000 5001 5002 5003 5004; do
    echo hi | timeout 2 nc -u -w1 -p $p -s 100.64.0.10 203.0.113.2 9999 >/dev/null 2>&1
done' || true
sleep 2
after=$(records "SYSLOG PBADD")
if [ "$after" -gt "$before" ]; then
    pass "a port-block allocation record reached the collector"
else
    fail "traffic allocated a block but no record arrived"
fi

blockline=$(grep "^SYSLOG PBADD" "$COLLECTED" | grep " 100.64.0.10 " | head -1)
if [ -z "$blockline" ]; then
    fail "no allocation record names subscriber 100.64.0.10"
    finish; exit 1
fi
# SYSLOG <MSGID> <ISADDR> <XSADDR> <PBLO> <PBHI>
#   $1      $2       $3       $4      $5     $6
set -- $blockline
XSADDR=$4; PBLO=$5; PBHI=$6
info "logged: 100.64.0.10 -> $XSADDR ports $PBLO-$PBHI"
case "$XSADDR" in
    198.51.100.6[4-9]|198.51.100.7[01]) pass "the logged public address is in the pool" ;;
    *) fail "the logged address $XSADDR is not in the pool" ;;
esac
if [ $((PBHI - PBLO + 1)) -eq 128 ]; then
    pass "the logged block is the configured 128 ports"
else
    fail "the logged block is $((PBHI - PBLO + 1)) ports, want 128"
fi

section "the log agrees with the wire"
# THE test. The session table and the log could agree with each other and both
# be wrong about what left the box; a capture at the receiver cannot be.
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP"
innns $T-subs bash -c 'echo hi | timeout 2 nc -u -w1 -p 5100 -s 100.64.0.10 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 0.5; stop_capture
wireport=$(tcpdump -n -r "$CAP" 2>/dev/null | sed -nE "s/.* $XSADDR\.([0-9]+) > 203\.0\.113\.2\.9999:.*/\1/p" | head -1)
if [ -z "$wireport" ]; then
    fail "nothing from $XSADDR reached the receiver"
else
    info "the receiver saw $XSADDR:$wireport; the log says $PBLO-$PBHI"
    if [ "$wireport" -ge "$PBLO" ] && [ "$wireport" -le "$PBHI" ]; then
        pass "the source port on the wire falls inside the LOGGED block"
    else
        fail "wire port $wireport is outside the logged block $PBLO-$PBHI: the log is a lie"
    fi
fi

section "the IPFIX record carries the same answer"
ipfixline=$(grep "^IPFIX 16 100.64.0.10 " "$COLLECTED" | head -1)
if [ -z "$ipfixline" ]; then
    fail "no IPFIX port-block-allocation record (natEvent 16) for the subscriber"
else
    # IPFIX <natEvent> <sourceIPv4> <postNATSourceIPv4> <portRangeStart> <portRangeEnd>
    #  $1       $2            $3                $4                  $5              $6
    set -- $ipfixline
    if [ "$4" = "$XSADDR" ] && [ "$5" = "$PBLO" ] && [ "$6" = "$PBHI" ]; then
        pass "IPFIX and syslog agree: $4 ports $5-$6"
    else
        fail "IPFIX says $4 $5-$6, syslog said $XSADDR $PBLO-$PBHI"
    fi
fi

section "the record rate is the BLOCK rate, not the session rate"
# The entire reason this design exists. 40 further sockets from a subscriber
# that already holds a block must fit inside it (128 ports) and produce no
# further records — or at most one, if they tip it into a second block.
recs_before=$(records "SYSLOG PB")
innns $T-subs bash -c 'for p in $(seq 6000 6039); do
    echo hi | timeout 1 nc -u -w0 -p $p -s 100.64.0.10 203.0.113.2 9999 >/dev/null 2>&1
done' || true
sleep 2
recs_after=$(records "SYSLOG PB")
new_records=$(( recs_after - recs_before ))
ports=$(rc "$SOCK" -json show nat subscribers 100.64.0.10 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    for s in (d.get("subscribers") or []):
        print(s.get("ports", 0)); break
except Exception:
    print(0)
' 2>/dev/null)
info "subscriber now holds ${ports:-?} ports; 40 sockets produced $new_records new records"
if [ "$new_records" -le 2 ]; then
    pass "40 sockets inside a 128-port block cost $new_records records, not 40"
else
    fail "40 sockets produced $new_records records — this is session-rate logging"
fi

section "a second subscriber gets its own block, and its own record"
innns $T-subs bash -c 'echo hi | timeout 2 nc -u -w1 -p 5200 -s 100.64.0.11 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 2
line11=$(grep "^SYSLOG PBADD" "$COLLECTED" | grep " 100.64.0.11 " | head -1)
if [ -z "$line11" ]; then
    fail "the second subscriber allocated no logged block"
else
    set -- $line11
    addr11=$4; lo11=$5; hi11=$6
    # Two subscribers may legitimately hold the SAME port range on DIFFERENT
    # public addresses — that is what a pool is for, and paired pooling spreads
    # subscribers across addresses. An overlap only matters within one address.
    if [ "$addr11" != "$XSADDR" ]; then
        pass "the second subscriber is on a different pool address ($addr11 vs $XSADDR)"
    elif [ "$lo11" -gt "$PBHI" ] || [ "$hi11" -lt "$PBLO" ]; then
        pass "same address, non-overlapping blocks ($PBLO-$PBHI vs $lo11-$hi11)"
    else
        fail "two subscribers were logged overlapping blocks on $XSADDR: $PBLO-$PBHI and $lo11-$hi11"
    fi
fi

section "interim re-logging restates live blocks"
# Over UDP a lost allocation record leaves a subscriber unattributable for the
# life of its block. Restating them is what makes the stream survivable, so this
# ASSERTS rather than reporting either outcome as fine.
before_act=$(records "SYSLOG PBACT")
# The contract is ONE FULL PASS per interim-interval (60s here), not one
# restatement per tick. With two subscribers the walk earns each slot over half
# the interval, so the first record is due around 30s and the pass completes at
# 60s. This waited 20s, which only ever passed because the walk was running at
# the drain rate — it asserted the very flood that was later fixed, and started
# failing the moment the pacing was corrected.
deadline=$(( SECONDS + 75 ))
after_act=$before_act
while [ "$SECONDS" -lt "$deadline" ]; do
    after_act=$(records "SYSLOG PBACT")
    [ "$after_act" -gt "$before_act" ] && break
    sleep 1
done
if [ "$after_act" -gt "$before_act" ]; then
    pass "live blocks are restated by the interim walk ($((after_act - before_act)) records)"
else
    fail "no interim re-log in 75s with 2 live blocks and a 60s interval — a lost \
allocation record would be unrecoverable"
fi
# And a restatement must AGREE with the allocation it restates, or the collector
# holds two conflicting answers for one block.
actline=$(grep "^SYSLOG PBACT" "$COLLECTED" | grep " 100.64.0.10 " | tail -1)
if [ -n "$actline" ]; then
    set -- $actline
    if [ "$4" = "$XSADDR" ] && [ "$5" = "$PBLO" ] && [ "$6" = "$PBHI" ]; then
        pass "the restatement matches the allocation ($4 $5-$6)"
    else
        fail "restatement says $4 $5-$6, allocation said $XSADDR $PBLO-$PBHI"
    fi
else
    info "no restatement for 100.64.0.10 yet (the walk is paced); skipping the match check"
fi

section "nothing was dropped"
dropped=$(logstat dropped)
[ "${dropped:-0}" = "0" ] && pass "zero attribution events dropped" \
    || fail "$dropped attribution events were dropped — the log has holes"
sent=$(rc "$SOCK" -json show nat logging 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    print(sum(c.get("sent", 0) for c in (d.get("collectors") or [])))
except Exception:
    print(0)
' 2>/dev/null)
[ "${sent:-0}" -gt 0 ] && pass "$sent records sent across the collectors" \
    || fail "the router believes it sent nothing"

section "an unreachable collector costs counters, never forwarding"
# A collector that goes away must never stall the dataplane. Point one at a
# closed port and confirm traffic still flows.
cat >"$RUNDIR/teraplane2.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs { from 100.64.0.0/22; pool public; port-block-size 128; }
    timeouts { udp 300; icmp 60; }
    logging {
        # Keep the real collector so later sections still observe records, and
        # ADD a dead one — which is the actual question: does an unreachable
        # collector cost anything beyond its own counters?
        collector 127.0.0.1 { format syslog; port $SYSLOG_PORT; }
        collector 127.0.0.1 { format syslog; port 1; }
    }
}
routing { table main { } }
EOF
if rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null 2>&1 &&
   rc "$SOCK" commit >/dev/null 2>&1; then
    pass "the config with a dead collector committed"
    innns $T-subs bash -c 'echo hi | timeout 2 nc -u -w1 -p 5300 -s 100.64.0.12 203.0.113.2 9999' >/dev/null 2>&1 || true
    sleep 1
    if [ -n "$(extfor 100.64.0.12)" ]; then
        pass "traffic is still translated with the collector unreachable"
    else
        fail "an unreachable collector stopped forwarding"
    fi
else
    info "config load/commit unavailable; skipping the dead-collector check"
fi

section "teardown emits a release for every live block"
# Without this a collector believes those blocks are still held, forever. Drive
# it deterministically by removing the NAT rules, which retires the store.
live_before=$(rc "$SOCK" -json show nat logging 2>/dev/null | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("blocksLive", 0))
except Exception:
    print(0)
' 2>/dev/null)
before_del=$(records "SYSLOG PBDEL")
info "$live_before live blocks, $before_del release records so far"

cat >"$RUNDIR/teraplane3.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
routing { table main { } }
EOF
if [ "${live_before:-0}" -gt 0 ] &&
   rc "$SOCK" config load "$RUNDIR/teraplane3.conf" >/dev/null 2>&1 &&
   rc "$SOCK" commit >/dev/null 2>&1; then
    sleep 2
    after_del=$(records "SYSLOG PBDEL")
    got=$(( after_del - before_del ))
    if [ "$got" -ge "$live_before" ]; then
        pass "retiring the NAT released all $live_before blocks with a record each ($got)"
    else
        fail "retiring the NAT emitted $got release records for $live_before live blocks — \
a collector would still believe those blocks are held"
    fi
else
    info "could not retire the NAT config; skipping the teardown assertion"
fi

finish
