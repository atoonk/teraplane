#!/usr/bin/env bash
# 370 — CGNAT port-block exhaustion: the wall nobody was told about, and the
# reclaim that takes the box back off it.
#
# 369 proves a block record is true. This proves the box says the right thing
# when blocks RUN OUT, which is a different failure and a nastier one.
#
# A block sits on a 64-port grid, 1008 slots per external address. Turning on
# port-block-size to make logging affordable therefore also caps how many
# SUBSCRIBERS an address can seat, whatever the port count says. Utilization was
# computed from ports alone, so an address seating its last possible subscriber
# reported near zero, and the refusal was called `pool-exhausted` against a pool
# that visibly had room. An operator following that number goes looking in the
# wrong place and finds nothing wrong.
#
#   sub 100.64.0.{10..14} ─ e370i (nat inside) teraplane e370w (nat outside)
#          pool 198.51.100.64/30, port-range 1024-3071, 1024-port blocks
#          => 4 addresses x 2 blocks each = EIGHT subscribers, total.
#
# A /30 is four addresses, not two: a pool prefix is routed to this box, so
# there is no broadcast domain on it and the all-zeros and all-ones hosts are
# ordinary usable addresses.
#
# The narrow port-range is what makes exhaustion reachable in a scenario: the
# grid is pinned outside it, so four subscribers fill the pool while holding
# four ports between them — 0.2% of the range. That gap between the two numbers
# is the entire point.
#
# What it pins:
#   * a fifth subscriber is refused, counted, and named as block-grid-full
#     rather than pool-exhausted
#   * utilization reports the BINDING resource: ~100%, not ~0.2%
#   * the grid is visible in `show nat` and in /metrics before it binds, so the
#     wall can be seen coming
#   * a refused subscriber does not damage the eight that fit
#   * when a subscriber goes idle, its block comes back on the configured
#     hold-down WITH NO TRAFFIC AT ALL, and the pool seats a new subscriber
source "$(dirname "$0")/../lib/common.sh"
T=e370
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

# poolstat FIELD — the first pool address's field from `show nat -json`.
poolstat() {
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    p = ((d.get('sessions') or {}).get('pools') or [])
except Exception:
    sys.exit()
if p: print(p[0].get('$1', ''))
" 2>/dev/null
}
# gridtotal FIELD — summed across every pool address.
gridtotal() {
    rc "$SOCK" -json show nat 2>/dev/null | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    p = ((d.get('sessions') or {}).get('pools') or [])
except Exception:
    sys.exit()
print(sum(int(x.get('$1') or 0) for x in p))
" 2>/dev/null
}
errcount() { # reason -> count from show nat errors -json
    rc "$SOCK" -json show nat errors 2>/dev/null | python3 -c "
import json, sys
try:
    for e in json.load(sys.stdin):
        if e.get('reason') == '$1':
            print(e.get('count', 0)); break
except Exception:
    pass
" 2>/dev/null
}
subcount() { # how many subscribers the store knows
    rc "$SOCK" -json show nat subscribers 2>/dev/null | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    print(len(d.get('subscribers') or []))
except Exception:
    print(0)
" 2>/dev/null
}
# talk IP — one UDP conversation from an inside host, best effort.
talk() {
    innns $T-subs bash -c "echo hi | timeout 2 nc -u -w1 -s $1 203.0.113.2 9999" \
        >/dev/null 2>&1 || true
}

section "Topology"
nsadd $T-subs; nsadd $T-wan
vlink ${T}i $T-subs eth0
for s in $(seq 10 19); do innns $T-subs ip addr add 100.64.0.$s/24 dev eth0; done
innns $T-subs ip route add default via 100.64.0.1
vlink ${T}w $T-wan eth0
innns $T-wan ip addr add 203.0.113.2/30 dev eth0
innns $T-wan ip route add default via 203.0.113.1
innns $T-wan ip route add 198.51.100.64/30 via 203.0.113.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; metrics { port 9970; } }
interfaces {
    ${T}i { driver afpacket; address 100.64.0.1/24;  nat inside;  }
    ${T}w { driver afpacket; address 203.0.113.1/30; nat outside; }
}
nat {
    pool tiny {
        prefix 198.51.100.64/30;
        port-range 1024-3071;
    }
    cgnat subs {
        from 100.64.0.0/24;
        pool tiny;
        port-block-size 1024;
        block-idle-timeout 5;
    }
    timeouts { udp 10; icmp 10; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-subs ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "the grid is reported before it binds"
# The whole finding: this had to be derivable, not merely true.
cap=$(gridtotal blocksCap)
if [ "${cap:-0}" -gt 0 ]; then
    pass "show nat reports block-grid capacity ($cap slots across the pool)"
else
    fail "no block-grid capacity is reported; exhaustion is invisible until it happens"
fi
expect_show "show nat prints the grid beside the ports" "$SOCK" "blocks" -- show nat

section "eight subscribers fit"
seated=0
for s in 10 11 12 13 14 15 16 17; do
    talk 100.64.0.$s
done
sleep 1
n=$(subcount)
info "the store knows $n subscribers"
used=$(gridtotal blocksUsed)
info "grid: $used/$cap slots used"
if [ "${used:-0}" -ge "${cap:-1}" ]; then
    pass "eight subscribers filled the whole grid, as the arithmetic says"
else
    fail "the grid is only $used/$cap after eight subscribers; the scenario is not at the wall"
fi

section "utilization reports the resource that actually ran out"
# THE assertion. Ports are ~4 of 2048 per address; the grid is full. If this
# reads near zero, an operator watching it sees a healthy pool refusing
# customers, and goes looking somewhere else entirely.
util=$(poolstat util)
bu=$(poolstat blockUtil)
pu=$(python3 -c "
import sys
try:
    u=float('$(poolstat portsUsed)'); f=float('$(poolstat portsFree)')
    print('%.4f' % (u/(u+f)) if u+f else '0')
except Exception:
    print('0')
")
info "utilization $util (blocks $bu, ports $pu)"
if python3 -c "import sys; sys.exit(0 if float('${util:-0}') >= 0.99 else 1)"; then
    pass "pool utilization reports ~100% on a grid-exhausted pool"
else
    fail "pool utilization reports $util while the pool cannot seat another subscriber"
fi
if python3 -c "import sys; sys.exit(0 if float('${pu:-1}') <= 0.05 else 1)"; then
    pass "port utilization is still ~0, which is why reporting it alone was misleading"
else
    info "port utilization is $pu; the two numbers do not diverge much in this run"
fi

section "the ninth subscriber is refused, and the reason names the grid"
before_grid=$(errcount block-grid-full)
before_pool=$(errcount pool-exhausted)
talk 100.64.0.18
sleep 1
after_grid=$(errcount block-grid-full)
after_pool=$(errcount pool-exhausted)
info "block-grid-full $before_grid -> $after_grid, pool-exhausted $before_pool -> $after_pool"
if [ "${after_grid:-0}" -gt "${before_grid:-0}" ]; then
    pass "the refusal is counted as block-grid-full"
else
    fail "a grid refusal was not counted as block-grid-full; reported as pool-exhausted it sends the investigation to the wrong number"
fi
expect_show "show nat errors explains the grid reason" "$SOCK" "block-grid-full" -- show nat errors

section "the eight that fit are undamaged"
# A refusal must cost the refused subscriber and nobody else. This is the
# property a pool-exhaustion bug most often breaks.
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP"
for s in 10 11 12 13 14 15 16 17; do talk 100.64.0.$s; done
sleep 0.5; stop_capture
srcs=$(tcpdump -n -r "$CAP" 2>/dev/null | sed -nE 's/.* (198\.51\.100\.6[456789])\.[0-9]+ > 203\.0\.113\.2\.9999:.*/\1/p' | sort -u | wc -l)
pkts=$(tcpdump -n -r "$CAP" 2>/dev/null | grep -c "203.0.113.2.9999" || true)
info "the receiver saw $pkts packets from $srcs pool addresses"
if [ "${pkts:-0}" -ge 8 ]; then
    pass "every seated subscriber still forwards after the pool was exhausted"
else
    fail "only $pkts of 8 seated subscribers forwarded after a refusal"
fi

section "reclaim happens on a clock, with no traffic at all"
# The reclaim walk used to ride the packet path, so the box with nothing to do —
# whose subscribers have all gone idle, whose blocks are the ones worth taking
# back — was exactly the box that never took them back. Nothing is sent for the
# whole of this section on purpose.
info "idling: udp timeout 10s, block hold-down 5s, no traffic"
deadline=$(( $(date +%s) + 45 ))
freed=0
while [ "$(date +%s)" -lt "$deadline" ]; do
    now=$(gridtotal blocksUsed)
    if [ "${now:-99}" -lt "${used:-0}" ]; then freed=1; break; fi
    sleep 2
done
now=$(gridtotal blocksUsed)
info "grid after idling: $now/$cap slots (was $used)"
if [ "$freed" = "1" ]; then
    pass "blocks were reclaimed with no packets flowing"
else
    fail "the grid is still $now/$cap after 45s of idling (udp 10s, hold-down 5s); reclaim depends on traffic"
fi

section "the pool seats a new subscriber again"
before=$(errcount block-grid-full)
talk 100.64.0.19
sleep 1
after=$(errcount block-grid-full)
if [ "${after:-0}" -eq "${before:-0}" ]; then
    pass "a new subscriber is seated on a reclaimed block"
else
    fail "a new subscriber was refused after reclaim: the slots came back but cannot be used"
fi

section "/metrics exposes the grid"
M=$(curl -s --max-time 3 http://127.0.0.1:9970/metrics 2>/dev/null || true)
for m in teraplane_nat_port_blocks_used teraplane_nat_port_blocks_capacity teraplane_nat_block_utilization; do
    if printf '%s' "$M" | grep -q "^$m{"; then
        pass "$m is exported"
    else
        fail "$m is missing from /metrics; the grid cannot be alerted on"
    fi
done

finish
