#!/usr/bin/env bash
# 404 — dual-stack flow tracking, stateful firewall and application policy.
# One router, one policy, IPv4 and IPv6 traffic at the same time, proving the
# two families run on the same architecture rather than in two test modes.
#
# Requires a binary built with a classifier: make build NDPI=static
#
#   lan 10.0.60.10 / 2001:db8:60::10 ─ e404a (lan-out) teraplane e404b (wan-in) ─ wan 10.0.61.10 / 2001:db8:61::10
source "$(dirname "$0")/../lib/common.sh"
T=e404
SOCK="$RUNDIR/$T.sock"

if ! grep -qa ndpi_finalize_initialization "$TERAPLANE" 2>/dev/null; then
    echo "SKIP: teraplane was built without a classifier (make build NDPI=static)"
    exit $E2E_SKIP
fi

section "Topology (dual stack)"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0
vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.60.10/24 dev eth0
innns $T-a ip -6 addr add 2001:db8:60::10/64 dev eth0 nodad
innns $T-a ip route add default via 10.0.60.1
innns $T-a ip -6 route add default via 2001:db8:60::1
innns $T-b ip addr add 10.0.61.10/24 dev eth0
innns $T-b ip -6 addr add 2001:db8:61::10/64 dev eth0 nodad
innns $T-b ip route add default via 10.0.61.1
innns $T-b ip -6 route add default via 2001:db8:61::1

cat >"$RUNDIR/protos.txt" <<'EOP'
host:"work.test"@WorkSite
host:"bad.test"@BadSite
EOP

# ONE policy, no family qualifiers anywhere: the same terms must govern both
# families. That is the product requirement this scenario exists to prove.
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; udp 30; icmp 10; }
    dpi { enable; packet-budget 8; classify-timeout 2; protocols-file $RUNDIR/protos.txt; }
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.60.1/24; address 2001:db8:60::1/64;
        ingress-acl lan-out;
    }
    ${T}b {
        driver afpacket;
        address 10.0.61.1/24; address 2001:db8:61::1/64;
        ingress-acl wan-in;
    }
}
acl {
    filter lan-out {
        term block-bad { application badsite; count blocked; action deny; }
        term open-web  { protocol tcp; destination-port [ 8080 8443 ]; state new; count opened; action permit; }
        term open-dns  { protocol udp; destination-port 9053; state new; action permit; }
        term open-ping { protocol icmpv6; icmp-type 128; state new; action permit; }
        term keep      { state established; count kept; action permit; }
        default-action deny;
    }
    filter wan-in {
        term returns { state established; count returned; action permit; }
        default-action deny;
    }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
# Warm both families' neighbor tables through permitted traffic.
innns $T-b ping -c1 -W1 10.0.60.10 >/dev/null 2>&1
innns $T-b ping -c1 -W1 2001:db8:60::10 >/dev/null 2>&1
rc "$SOCK" clear flows -all >/dev/null 2>&1

jget() { rc "$SOCK" -json "$@" 2>/dev/null | python3 -c "
import json,sys
try: print(json.load(sys.stdin).get('$JKEY',''))
except Exception: print('')
" 2>/dev/null; }
flowfield() { JKEY="$1" jget show flows; }
settled_hits() {
    local term="$1" a b
    a=$(acl_hits "$SOCK" "$term")
    for i in $(seq 1 20); do
        sleep 0.4; b=$(acl_hits "$SOCK" "$term")
        [ "$a" = "$b" ] && break
        a="$b"
    done
    echo "$a"
}

section "IPv6 traffic is tracked by the same flow table"
http_server $T-b "2001:db8:61::10" 8080
expect_http "IPv6 client reaches the server through the router" $T-a "http://[2001:db8:61::10]:8080/"
expect_show "an IPv6 flow appears in show flows" "$SOCK" "tcp .*\\[2001:db8:60::10\\].*\\[2001:db8:61::10\\]:8080" -- show flows
expect_show "the IPv6 flow reached an established state" "$SOCK" "\\[2001:db8:61::10\\]:8080.*(established|closing|closed)" -- show flows

section "IPv4 traffic is tracked by the same table, at the same time"
http_server $T-b 10.0.61.10 8080
expect_http "IPv4 client reaches the server" $T-a "http://10.0.61.10:8080/"
expect_show "an IPv4 flow appears alongside" "$SOCK" "tcp .*10\.0\.60\.10.*10\.0\.61\.10:8080" -- show flows
v4=$(flowfield tcp)
if [ -n "$v4" ] && [ "$v4" -ge 2 ] 2>/dev/null; then
    pass "both families' TCP flows are in one table ($v4 tcp flows)"
else
    fail "tcp flow count is '$v4'"
fi

section "the stateful return path works for IPv6"
# wan-in permits only `state established`, so the v6 reply above proves it.
if [ "$(settled_hits returns)" -gt 0 ]; then
    pass "return traffic matched state established (both families share the term)"
else
    fail "the returns term never matched"
fi

section "an unsolicited IPv6 connection is denied"
# The listener is checked from its own host first: "denied" read off a
# connection to a port nothing listens on proves nothing.
http_server $T-a 2001:db8:60::10 7777
expect_tcp_open "a service listens on the LAN host's IPv6 address" $T-a 2001:db8:60::10 7777
expect_tcp_refused "unsolicited IPv6 inbound is denied (no flow, default deny)" $T-b 2001:db8:60::10 7777

section "IPv6 ICMP tracking and expiry"
innns $T-a ping -6 -c1 -W1 2001:db8:61::10 >/dev/null 2>&1
expect_show "an ICMPv6 flow is tracked" "$SOCK" "icmpv6 .*\\[2001:db8:61::10\\]" -- show flows
no_icmp6() { ! rc "$SOCK" show flows 2>/dev/null | grep -q "^icmpv6"; }
expect_eventually "the ICMPv6 flow expires on its idle timeout" 40 no_icmp6

section "application classification over IPv6"
http_server $T-b "2001:db8:61::10" 8443
innns $T-a bash -c 'timeout 3 openssl s_client -6 -connect [2001:db8:61::10]:8443 -servername portal.work.test </dev/null' >/dev/null 2>&1
expect_show "the IPv6 flow is classified as WorkSite" "$SOCK" "WorkSite" -- show applications
expect_show "show flows carries the application on the IPv6 row" "$SOCK" "\\[2001:db8:61::10\\]:8443.*WorkSite" -- show flows

section "application DENY over IPv6"
b=$(acl_hits "$SOCK" block-bad)
http_server $T-b "2001:db8:61::10" 8443
innns $T-a bash -c 'timeout 3 openssl s_client -6 -connect [2001:db8:61::10]:8443 -servername evil.bad.test </dev/null' >/dev/null 2>&1
a=$(settled_hits block-bad)
if [ "$a" -gt "$b" ] 2>/dev/null; then
    pass "block-bad denied the classified IPv6 flow ($b -> $a)"
else
    fail "the IPv6 application deny never matched ($b -> $a)"
fi
JKEY=appDeniedFlows
denied=$(jget show dpi)
if [ -n "$denied" ] && [ "$denied" -ge 1 ] 2>/dev/null; then
    pass "the IPv6 flow is counted as application-denied ($denied)"
else
    fail "appDeniedFlows=$denied"
fi

section "one view spans both families"
expect_show "show applications aggregates across families" "$SOCK" "WorkSite" -- show applications
expect_show "an IPv6-scoped filter lists only IPv6" "$SOCK" "2001:db8:" -- show flows -src 2001:db8:60::10
expect_noshow "the IPv6-scoped filter excludes IPv4" "$SOCK" "10\.0\.60\.10" -- show flows -src 2001:db8:60::10
expect_noshow "an IPv4-scoped filter excludes IPv6" "$SOCK" "2001:db8:" -- show flows -src 10.0.60.10

section "clear and lifecycle across both families"
rc "$SOCK" clear flows -all >/dev/null 2>&1
if [ "$(flowfield active)" = "0" ]; then
    pass "clear emptied both families"
else
    fail "after clear: $(flowfield active) flows"
fi
drain() { [ "$(JKEY=inFlight jget show dpi)" = "0" ]; }
if wait_for 20 drain; then
    pass "classifier state drains after a dual-stack clear (${WAIT_ELAPSED_MS}ms)"
else
    fail "classifier state did not drain (inFlight=$(JKEY=inFlight jget show dpi), dpi says: $(rc "$SOCK" show dpi | tr '\n' ' '))"
fi
expect_http "IPv4 still forwards after the clear" $T-a "http://10.0.61.10:8080/"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then
    fail "panics nonzero"
else
    pass "panics counter is zero"
fi
finish
