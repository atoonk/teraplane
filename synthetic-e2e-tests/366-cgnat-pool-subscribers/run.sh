#!/usr/bin/env bash
# 366 — carrier-grade NAT: a pool of public addresses, subscribers behind it, and the
# per-subscriber limits that stop one of them taking the pool. This is the M3 surface
# (docs/DESIGN-CGNAT.md §5) driven on a live daemon rather than in unit tests.
#
# What it pins:
#   * a `pool` expands to real addresses (a /29 gives all 8: a pool prefix is
#     routed to the box, so there is no broadcast domain on it)
#     and a `cgnat` rule translates subscribers behind it
#   * paired pooling: one subscriber leaves from ONE external address, so a remote sees
#     one identity per subscriber (RFC 4787 REQ-2)
#   * endpoint-independent mapping: one inside socket keeps one external port whoever it
#     talks to (RFC 4787 REQ-1) — the property every STUN-based application needs
#   * per-subscriber limits are enforced and, crucially, the refusal is COUNTED, so
#     "why can this customer not get out" has an answer
#   * `show nat subscribers` and `show nat errors` answer it
#
#   sub1 100.64.0.10 ┐
#   sub2 100.64.0.11 ├─ e366i (nat inside) teraplane e366w (nat outside, 203.0.113.1/30)
#   sub3 100.64.0.12 ┘                                             └ wan 203.0.113.2/30
#                     pool 198.51.100.64/29, ROUTED to the router
#
# The pool is a routed prefix, not an on-link one, which is how a public allocation
# actually reaches a NAT box: the upstream routes it to us. An on-link pool would need
# the dataplane to answer ARP for addresses no interface owns — worth having, not built,
# and recorded in docs/DESIGN-CGNAT.md rather than pretended.
source "$(dirname "$0")/../lib/common.sh"
T=e366
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

# extfor prints the external address:port a subscriber's traffic was translated to.
extfor() {
    rc "$SOCK" -json show nat sessions -inside "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
for s in (d.get("sessions") or []):
    print(s.get("external", ""))
' 2>/dev/null
}
subfield() { # address field
    rc "$SOCK" -json show nat subscribers "$1" 2>/dev/null | python3 -c "
import json, sys
try:
    d = json.load(sys.stdin)
    subs = d.get('subscribers') or []
    print(subs[0].get('$2', 0) if subs else 0)
except Exception:
    print(0)
" 2>/dev/null || echo 0
}
errcount() { # reason
    rc "$SOCK" -json show nat errors 2>/dev/null | python3 -c "
import json, sys
try:
    for e in json.load(sys.stdin):
        if e.get('reason') == '$1':
            print(e.get('count', 0)); break
    else: print(0)
except Exception:
    print(0)
" 2>/dev/null || echo 0
}

section "Topology (three subscribers in 100.64/10 behind a public pool)"
nsadd $T-s1; nsadd $T-s2; nsadd $T-wan
vlink ${T}i $T-s1 eth0
innns $T-s1 ip addr add 100.64.0.10/24 dev eth0
innns $T-s1 ip addr add 100.64.0.11/24 dev eth0
innns $T-s1 ip addr add 100.64.0.12/24 dev eth0
innns $T-s1 ip route add default via 100.64.0.1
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
    pool public { prefix 198.51.100.64/29; }
    cgnat subs {
        from 100.64.0.0/10;
        pool public;
        max-sessions-per-subscriber 8;
        max-ports-per-subscriber 4;
    }
    timeouts { udp 300; icmp 60; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }
innns $T-s1 ping -c1 -W1 100.64.0.1 >/dev/null 2>&1

section "the pool and the rule are in the config"
expect_show "the pool is present"       "$SOCK" "public"     -- show config
expect_show "the cgnat rule is present" "$SOCK" "cgnat subs" -- show config
expect_show "show nat reports the cgnat rule" "$SOCK" "subs" -- show nat

section "subscribers are translated behind the pool"
# One UDP flow per subscriber. nc -w1 sends and exits; the session is what we inspect.
for s in 10 11 12; do
    innns $T-s1 bash -c "echo hi | timeout 2 nc -u -w1 -p 5000 -s 100.64.0.$s 203.0.113.2 9999" >/dev/null 2>&1 || true
done
sleep 0.5
for s in 10 11 12; do
    ext=$(extfor 100.64.0.$s | head -1)
    if [ -n "$ext" ]; then
        pass "subscriber 100.64.0.$s is translated (${ext})"
    else
        fail "subscriber 100.64.0.$s got no session"
    fi
done
# Every external must come from the pool, never the interface address.
if rc "$SOCK" show nat sessions 2>/dev/null | grep -qE "198\.51\.100\.6[4-9]|198\.51\.100\.7[01]"; then
    pass "translations use pool addresses (198.51.100.65-70)"
else
    info "external addresses seen: $(rc "$SOCK" show nat sessions 2>/dev/null | awk 'NR>1{print $4}' | sort -u | tr '\n' ' ')"
    fail "translations are not using the pool"
fi

section "on the wire: the receiver sees the pool, never the subscriber"
# The session table is the router's own bookkeeping; this asserts what actually
# arrives at the WAN host. A capture on the receiver is the only thing that
# proves the source was rewritten on the packet, not merely recorded as intended.
CAP="$RUNDIR/wan.pcap"; capture $T-wan eth0 "udp port 9999" "$CAP"
for s in 10 11 12; do
    innns $T-s1 bash -c "echo hi | timeout 2 nc -u -w1 -p 7000 -s 100.64.0.$s 203.0.113.2 9999" >/dev/null 2>&1 || true
done
sleep 0.3; stop_capture
pcap_has  "the WAN host sees a pool source address on the wire" "$CAP" \
    "198\.51\.100\.6[4-9]\.[0-9]+ > 203\.0\.113\.2\.9999|198\.51\.100\.7[01]\.[0-9]+ > 203\.0\.113\.2\.9999"
pcap_lacks "no subscriber (100.64.x) source ever reaches the wire"  "$CAP" "100\.64\.0\.1[012]\."

section "paired pooling: one subscriber, one external address"
# Several sockets from one subscriber must all leave from the same address.
for p in 5101 5102 5103 5104; do
    innns $T-s1 bash -c "echo hi | timeout 2 nc -u -w1 -p $p -s 100.64.0.10 203.0.113.2 9999" >/dev/null 2>&1 || true
done
sleep 0.5
addrs=$(extfor 100.64.0.10 | cut -d: -f1 | sort -u | wc -l)
[ "${addrs:-0}" = "1" ] && pass "all of subscriber 100.64.0.10's traffic leaves from one address" \
    || fail "subscriber 100.64.0.10 was split across $addrs external addresses"

section "show nat subscribers"
expect_show "the subscriber is listed"        "$SOCK" "100.64.0.10" -- show nat subscribers
expect_show "the per-subscriber limits show"  "$SOCK" "limits"      -- show nat subscribers
sess=$(subfield 100.64.0.10 sessions)
ports=$(subfield 100.64.0.10 ports)
info "subscriber 100.64.0.10: ${sess} sessions, ${ports} ports"
[ "${sess:-0}" -ge 1 ] && pass "the subscriber's sessions are counted" || fail "no sessions counted"

section "per-subscriber limits are enforced AND counted"
# The port limit is 4; each new source port is a new mapping, so opening more
# than four sockets must start failing.
before=$(errcount subscriber-port-limit)
for p in $(seq 5200 5215); do
    innns $T-s1 bash -c "echo hi | timeout 1 nc -u -w1 -p $p -s 100.64.0.10 203.0.113.2 9999" >/dev/null 2>&1 || true
done
sleep 0.5
after=$(errcount subscriber-port-limit)
ports=$(subfield 100.64.0.10 ports)
info "ports held after the burst: ${ports} (limit 4); port-limit refusals: ${before} -> ${after}"
[ "${ports:-99}" -le 4 ] && pass "the subscriber is held to its port limit" \
    || fail "the subscriber holds ${ports} ports against a limit of 4"
[ "${after:-0}" -gt "${before:-0}" ] && pass "the refusal is counted (show nat errors explains the outage)" \
    || fail "the limit was enforced silently: nobody could explain why the customer is stuck"

section "show nat errors"
expect_show "the refusal table lists the reasons" "$SOCK" "subscriber-port-limit" -- show nat errors
expect_show "the table says what each reason means" "$SOCK" "max-ports-per-subscriber" -- show nat errors

section "the limit binds the offender and nobody else"
# The capped subscriber is genuinely stuck — that is the point of a limit —
# while its neighbours are unaffected. Both halves matter: a limit that also
# takes out the neighbours is an outage, and one that does not bind is decoration.
if innns $T-s1 ping -c1 -W1 -I 100.64.0.10 203.0.113.2 >/dev/null 2>&1; then
    info "the capped subscriber still got an ICMP mapping (it had ports left)"
else
    pass "the subscriber at its port limit is held there"
fi
if innns $T-s1 ping -c2 -W2 -I 100.64.0.12 203.0.113.2 >/dev/null 2>&1; then
    pass "a different subscriber still reaches the internet"
else
    fail "one subscriber hitting its limit took its neighbours offline"
fi

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
