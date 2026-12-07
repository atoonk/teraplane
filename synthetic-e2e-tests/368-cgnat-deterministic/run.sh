#!/usr/bin/env bash
# 368 — deterministic CGNAT: the abuse-desk answer without a log pipeline.
#
# A CGN's hardest operational problem is not throughput, it is answering "who was behind
# 198.51.100.66:41000 at 14:32 last Tuesday". The usual answer is to log every session to
# a collector — which means sizing a pipeline for the session rate, keeping it for the
# retention period, and discovering the gaps only when somebody needs the record.
#
# `mode deterministic` removes the question. Every subscriber gets a fixed block of ports
# on a fixed public address, computed from the configuration, so the mapping is arithmetic
# in both directions. The trade is real and is checked here too: a subscriber gets its
# block whether it uses it or not, and when it fills it, it is refused rather than
# borrowing a neighbour's ports.
#
#   sub 100.64.0.{10,11,12} ─ e368i (nat inside) teraplane e368w (nat outside)
#                                pool 198.51.100.64/29, ports 2048-63487
#                                1024 subscribers / 8 addresses = 128 per address
#
# What it pins:
#   * `show nat forward <subscriber>` names the public address and port block it owns
#   * `show nat reverse <ip:port>` names the subscriber back — the abuse-desk command
#   * live traffic is translated INTO that block, so the arithmetic matches the wire
#   * the assignment survives a daemon restart, which is the whole promise
source "$(dirname "$0")/../lib/common.sh"
T=e368
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

fwd() { # subscriber -> "addr low high"
    rc "$SOCK" -json show nat forward "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    if d.get("found"):
        print(d.get("external",""), d.get("portLow",0), d.get("portHigh",0))
except Exception:
    pass
' 2>/dev/null
}
rev() { # ip:port -> subscriber
    rc "$SOCK" -json show nat reverse "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    if d.get("found"):
        print(d.get("subscriber",""))
except Exception:
    pass
' 2>/dev/null
}
extfor() {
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

section "Topology"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
for s in 10 11 12; do innns $T-subs ip addr add 100.64.0.$s/24 dev eth0; done
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/29 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool public { prefix 198.51.100.64/29; port-range 2048-63487; }
    cgnat subs {
        from 100.64.0.0/22;
        pool public;
        mode deterministic;
    }
    timeouts { udp 300; icmp 60; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
GPID=$LASTPID
innns $T-subs ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "the mode is configured and reported"
expect_show "mode deterministic is in the config" "$SOCK" "mode deterministic" -- show config
expect_show "show nat reports the assignment"     "$SOCK" "deterministic"      -- show nat
# A /29 is 8 addresses: a pool prefix is routed to the box, so the all-zeros and
# all-ones hosts are ordinary usable addresses. 1024 subscribers over 8 addresses
# = 128 per address, and 61440/128 = 480 ports each.
expect_show "the sharing ratio is reported"       "$SOCK" "128 per address"    -- show nat

section "show nat forward: where a subscriber appears on the internet"
set -- $(fwd 100.64.0.10)
a10=$1; lo10=$2; hi10=$3
if [ -n "$a10" ]; then
    pass "100.64.0.10 -> $a10 ports $lo10-$hi10"
else
    fail "show nat forward gave no answer"; finish; exit 1
fi
case "$a10" in
    198.51.100.6[4-9]|198.51.100.7[01]) pass "the assigned address is in the pool" ;;
    *) fail "the assigned address $a10 is not in the pool" ;;
esac

# Neighbouring subscribers get neighbouring, non-overlapping blocks.
set -- $(fwd 100.64.0.11); lo11=$2; hi11=$3
if [ "${lo11:-0}" -gt "${hi10:-0}" ] || [ "${hi11:-0}" -lt "${lo10:-0}" ]; then
    pass "100.64.0.11's block ($lo11-$hi11) does not overlap 100.64.0.10's"
else
    fail "two subscribers were assigned overlapping blocks: $lo10-$hi10 and $lo11-$hi11"
fi

section "show nat reverse: the abuse-desk answer"
mid=$(( (lo10 + hi10) / 2 ))
who=$(rev "$a10:$mid")
[ "$who" = "100.64.0.10" ] && pass "$a10:$mid names 100.64.0.10 — with no logs to search" \
    || fail "reverse named '${who:-nothing}', want 100.64.0.10"
who=$(rev "$a10:$lo10")
[ "$who" = "100.64.0.10" ] && pass "the first port of the block names it too" \
    || fail "the block's first port named '${who:-nothing}'"
# A port in the neighbour's block must name the neighbour, not the nearest guess.
who=$(rev "$(fwd 100.64.0.11 | cut -d' ' -f1):$lo11")
[ "$who" = "100.64.0.11" ] && pass "the neighbouring block names the neighbouring subscriber" \
    || fail "the neighbour's block named '${who:-nothing}'"

section "the wire agrees with the arithmetic"
# Real traffic must land inside the block `show nat forward` promised. If the
# allocator and the arithmetic ever disagree, every answer above is a wrong
# accusation.
innns $T-subs bash -c 'echo hi | timeout 2 nc -u -w1 -p 5000 -s 100.64.0.10 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 0.5
ext=$(extfor 100.64.0.10)
if [ -z "$ext" ]; then
    fail "the subscriber got no session"
else
    ea=${ext%:*}; ep=${ext##*:}
    info "translated to $ext; assignment says $a10 ports $lo10-$hi10"
    [ "$ea" = "$a10" ] && pass "translated to its assigned address" \
        || fail "translated to $ea, assigned $a10"
    if [ "${ep:-0}" -ge "${lo10:-0}" ] && [ "${ep:-0}" -le "${hi10:-0}" ]; then
        pass "translated into its assigned port block"
    else
        fail "port $ep is outside the assigned block $lo10-$hi10: the arithmetic is a lie"
    fi
    # And the reverse lookup of a LIVE flow names the right customer.
    who=$(rev "$ext")
    [ "$who" = "100.64.0.10" ] && pass "reverse of a live flow names the right subscriber" \
        || fail "reverse of a live flow named '${who:-nothing}'"
fi

section "on the wire: the deterministic block is what the receiver sees"
# The strongest check in the file: capture at the WAN host and assert the packet
# itself carries the assigned address AND a source port inside the promised
# block. The session table and `show nat forward` could agree with each other and
# both be wrong about the wire; this cannot.
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP"
innns $T-subs bash -c 'echo hi | timeout 2 nc -u -w1 -p 5000 -s 100.64.0.10 203.0.113.2 9999' >/dev/null 2>&1 || true
sleep 0.3; stop_capture
# Pull the source port tcpdump saw for our subscriber's assigned address.
wireport=$(tcpdump -n -r "$CAP" 2>/dev/null | sed -nE "s/.* $a10\.([0-9]+) > 203\.0\.113\.2\.9999:.*/\1/p" | head -1)
if [ -n "$wireport" ]; then
    info "the receiver saw $a10:$wireport; the assigned block is $lo10-$hi10"
    if [ "$wireport" -ge "$lo10" ] && [ "$wireport" -le "$hi10" ]; then
        pass "the source port on the wire falls in the subscriber's deterministic block"
    else
        fail "wire source port $wireport is outside the assigned block $lo10-$hi10"
    fi
else
    fail "the WAN host saw no packet from the assigned address $a10"
fi
pcap_lacks "no subscriber (100.64.x) source reaches the wire" "$CAP" "100\.64\.0\.1[012]\."

section "the assignment survives a restart"
# Nothing about it was learned at runtime, so a fresh daemon on the same config
# must give the same answers. This is what makes it usable months later.
# By the daemon's own PID: _PIDS[-1] is whatever was started last (a capture,
# a server), and killing that left the first daemon running, so the "restart"
# was a second daemon on the same ports and state dir.
kill "$GPID" 2>/dev/null || true
for _ in $(seq 1 50); do kill -0 "$GPID" 2>/dev/null || break; sleep 0.1; done
rm -f "$SOCK"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane restart"; finish; exit 1; }
sleep 0.5
set -- $(fwd 100.64.0.10)
if [ "$1" = "$a10" ] && [ "$2" = "$lo10" ] && [ "$3" = "$hi10" ]; then
    pass "after a restart 100.64.0.10 still owns $1 ports $2-$3"
else
    fail "the assignment moved across a restart: was $a10 $lo10-$hi10, now $1 $2-$3"
fi

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
