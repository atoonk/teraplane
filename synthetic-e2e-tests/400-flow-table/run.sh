#!/usr/bin/env bash
# 400 — the generic flow table (docs/DESIGN-DPI.md M1). Real TCP, UDP and ICMP
# conversations across the router with `system { flows { enable; } }`, asserting
# on three independent axes the way 04-acl-filtering does: the daemon's own
# view (show flows / the REST summary), real client-server behaviour, and the
# table's invariants surviving churn.
#
# What this scenario is really guarding:
#   - a conversation is ONE flow, not two (the reverse key finds it)
#   - a denied packet creates no flow (policy decides what the table learns)
#   - flows expire on their idle timeout, and `clear flows` reclaims them
#   - a config commit does not drop tracked flows (the shape-key rule)
#
#   hostA 10.0.40.10 ─ e400a (ingress-acl guard) teraplane e400b ─ hostB 10.0.41.10
source "$(dirname "$0")/../lib/common.sh"
T=e400
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.40.10/24 dev eth0
innns $T-a ip route add default via 10.0.40.1
innns $T-b ip addr add 10.0.41.10/24 dev eth0
innns $T-b ip route add default via 10.0.41.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows {
        enable;
        udp 30;
        icmp 5;
    }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.40.1/24; ingress-acl guard; }
    ${T}b { driver afpacket; address 10.0.41.1/24; }
}
acl {
    filter guard {
        term drop-telnet { protocol tcp; destination-port 23; action deny; }
        default-action permit;
    }
    # No filter on ${T}b, on purpose: system flows tracks every interface
    # by itself, so the reply direction is observed without a permit-all
    # chain attached to make it so (that crutch is what this used to need).
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# Warm both directions' neighbor entries so no assertion below is really
# measuring first-packet ARP (the 04-acl-filtering lesson). The warm-up echo
# REPLY ingresses the filtered interface and is itself tracked, so clear the
# table afterwards: this scenario asserts on exact flow counts.
_ping $T-b "" 10.0.40.10 >/dev/null 2>&1
rc "$SOCK" clear flows -all >/dev/null 2>&1

# flowcount reads the active flow count out of the JSON summary; jq is not a
# dependency anywhere in this suite, so python does the reading (the
# 371-cgnat-churn-soak idiom).
flowcount() {
    rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('active',''))
except Exception: print('')
" 2>/dev/null
}
flowfield() {
    rc "$SOCK" -json show flows 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('$1',''))
except Exception: print('')
" 2>/dev/null
}

section "the table is enabled and empty before any traffic"
expect_show "show flows reports tracking is on" "$SOCK" "flows: .* active of" -- show flows
[ "$(flowcount)" = "0" ] && pass "no flows before traffic" || fail "flow count is '$(flowcount)', want 0"

section "one TCP conversation is ONE flow, both directions"
http_server $T-b 10.0.41.10 9400
# http_server backgrounds its listener with no readiness handshake, so connect
# once through the retrying helper before asserting on exact counts.
expect_http "hostB's listener is up and reachable through the router" $T-a "http://10.0.41.10:9400/"
# Let that conversation finish before the table is cleared. A packet in the
# middle of a connection creates a flow, so a FIN or its ACK that crosses the
# router after the clear is a second flow, and this section counts flows. Two
# runs in 22 failed on exactly that before this wait was here.
tcp_closed() { rc "$SOCK" show flows -proto tcp 2>/dev/null | grep -q "^tcp .*closed"; }
wait_for 5 tcp_closed
sleep 0.5   # the last ACK follows the second FIN
rc "$SOCK" clear flows -all >/dev/null 2>&1
expect_tcp_open "hostA -> hostB:9400 connects" $T-a 10.0.41.10 9400
n=$(flowcount)
if [ "$n" = "1" ]; then pass "the TCP conversation is a single flow"
else
    fail "TCP conversation produced $n flows, want 1"
    rc "$SOCK" show flows 2>&1 | grep -E "^(tcp|udp|icmp)" | head -8 | while read -r l; do info "listed: $l"; done
fi
expect_show "the flow is listed with its endpoints" "$SOCK" "tcp .*10\.0\.40\.10:.*10\.0\.41\.10:9400" -- show flows
# The reply direction proves bidirectional tracking. Asserting literally on
# "established" would be asserting on the client's teardown timing instead:
# expect_tcp_open completes and closes, so by the time we look the coarse TCP
# state has usually moved on to closing/closed. seenReply is the property that
# actually matters, and it is monotonic.
seen=$(rc "$SOCK" -json show flows -proto tcp 2>/dev/null | python3 -c "
import json,sys
try:
    d=json.load(sys.stdin)
    print(any(f.get('seenReply') for f in (d.get('flows') or [])))
except Exception: print('')
" 2>/dev/null)
if [ "$seen" = "True" ]; then pass "the reply direction was tracked (seenReply)"
else fail "no TCP flow saw its reply — the return path is not being tracked"; fi
expect_show "the flow state advanced past syn-sent" "$SOCK" "tcp .*(established|closing|closed)" -- show flows

section "a denied packet creates no flow"
before=$(flowcount)
expect_tcp_refused "hostA -> hostB:23 is denied by the ACL" $T-a 10.0.41.10 23
after=$(flowcount)
if [ "$before" = "$after" ]; then pass "the denied SYN created no flow ($after)"
else fail "denied traffic created a flow ($before -> $after)"; fi

section "UDP and ICMP are tracked, each conversation once"
innns $T-a bash -c 'echo probe | timeout 2 nc -u -w1 10.0.41.10 9401' >/dev/null 2>&1
_ping $T-a "" 10.0.41.10 >/dev/null 2>&1
expect_show "a UDP flow appears" "$SOCK" "udp .*10\.0\.41\.10:9401" -- show flows
expect_show "an ICMP flow appears" "$SOCK" "icmp .*10\.0\.41\.10" -- show flows

section "filters narrow the listing"
expect_show "show flows -proto tcp lists only tcp" "$SOCK" "tcp " -- show flows -proto tcp
expect_noshow "show flows -proto tcp hides udp" "$SOCK" "udp " -- show flows -proto tcp
expect_noshow "an unmatched src filter lists nothing" "$SOCK" "10\.0\.40\.10" -- show flows -src 192.0.2.99

section "a config commit does not drop tracked flows"
before=$(flowcount)
rc "$SOCK" set acl filter guard term drop-echo protocol udp >/dev/null 2>&1
rc "$SOCK" set acl filter guard term drop-echo destination-port 7 >/dev/null 2>&1
rc "$SOCK" set acl filter guard term drop-echo action deny >/dev/null 2>&1
if rc "$SOCK" commit >/dev/null 2>&1; then pass "commit succeeded"; else fail "commit failed"; fi
after=$(flowcount)
if [ -n "$after" ] && [ "$after" -ge "$before" ] 2>/dev/null; then
    pass "flows survived the commit ($before -> $after)"
else
    fail "the commit dropped tracked flows ($before -> $after)"
fi

section "idle flows expire on their own timeout"
# icmp is configured at 5s and udp at 30s, so the ICMP flow must go first and
# the run must not have to wait for a default 300s idle.
# Expiry granularity: the wheel visits a slot every 8s, and a record whose
# deadline falls inside the tick it is visited in is re-filed one slot forward
# (flowcore_wheel.go). So the worst case is the timeout plus two ticks, 21s
# for the 5s configured above, and 40s is margin. A timeout shorter than a
# tick is on purpose: it is the case where a flow created early in a tick was
# filed behind the sweep cursor and stayed listed (about one run in thirty).
# wait_for invokes its argument as a command, not through a shell, so the
# condition is a function rather than a string.
no_icmp_flow() { ! rc "$SOCK" show flows 2>/dev/null | grep -q "^icmp"; }
expect_eventually "the ICMP flow expires within its idle timeout + wheel granularity" 40 no_icmp_flow
# What was still there, if the wait failed: the line is the whole diagnosis.
no_icmp_flow || rc "$SOCK" show flows 2>&1 | grep "^icmp" | head -5 | while read -r l; do info "still listed: $l"; done
if [ "$(flowfield expired)" -gt 0 ] 2>/dev/null; then pass "the expired counter advanced"
else fail "expired counter is '$(flowfield expired)'"; fi

section "clear flows reclaims, and the table keeps working afterwards"
rc "$SOCK" clear flows -all >/dev/null 2>&1
if [ "$(flowcount)" = "0" ]; then pass "clear flows -all emptied the table"
else fail "after clear: $(flowcount) flows remain"; fi
expect_tcp_open "traffic still forwards after a clear" $T-a 10.0.41.10 9400
if [ "$(flowcount)" -ge 1 ] 2>/dev/null; then pass "new flows are tracked after a clear"
else fail "no flow created after the clear"; fi

section "the unfiltered clear form refuses to run by accident"
out=$(rc "$SOCK" clear flows 2>&1)
if printf '%s' "$out" | grep -qi -- "-all"; then
    pass "clear flows without a filter demands -all"
else
    fail "clear flows ran without -all (said: $out)"
fi

section "accounting drains to zero and nothing was refused"
for f in tableFull indexFull; do
    v=$(flowfield $f)
    if [ "$v" = "0" ]; then pass "$f is zero"; else fail "$f is $v — flows went untracked"; fi
done

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then
    fail "panics nonzero"
else
    pass "panics counter is zero"
fi
finish
