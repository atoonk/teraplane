#!/usr/bin/env bash
# 430 — two source-NAT rules on one box: deterministic CGNAT for the subscriber
# space, and a plain masquerade for a branch that arrives over GRE.
#
# Found on the three-host physical lab. GRE decapsulated correctly, the tunnel's
# ingress ACL matched (permit-icmp, permit-iperf and deny-telnet all counted),
# BGP was up and the service prefix resolved out of the NAT outside interface —
# and every branch packet was dropped anyway. `show nat` said `out-of-ports`
# against a pool reporting 0/64512 ports used, which is not a state a working
# allocator can be in.
#
# The cause was composition, not GRE. Deterministic assignment was installed on
# the SHARED port space whenever any deterministic cgnat rule existed, and the
# allocator then routed every flow in the store through the deterministic map —
# including the masquerade's, whose inside addresses that map has never heard
# of. One deterministic rule silently disabled every other source-NAT rule on
# the box.
#
# No other scenario runs two source-NAT rules with disjoint sources at once:
# 368 is deterministic CGNAT alone, 03 is masquerade alone, and each is green in
# isolation, which is exactly why this shipped.
#
#   branch 10.252.0.10 ═ GRE key 4242 over 172.31.213.0/24 ═ gre-branch (nat inside, acl)
#                                                                  │  masquerade → 172.31.215.2
#   sub 10.200.0.10 ───────────── e430i (nat inside) ── teraplane ──────┤
#                                 deterministic, pool 198.51.100.0/29
#                                                                  └─ e430o (nat outside) ─ svc 10.250.0.20
#                                                                        BGP: 10.250.0.0/24 from 172.31.215.10
source "$(dirname "$0")/../lib/common.sh"
T=e430
SOCK="$RUNDIR/$T.sock"
modprobe ip_gre 2>/dev/null || true

# BGP is how the physical lab resolves the service prefix, and it is the leg
# that makes the outside interface the egress. Without bird the composition is
# still worth testing, so the route is configured statically instead and only
# the BGP assertions are dropped.
HAVE_BGP=0; command -v bird >/dev/null 2>&1 && HAVE_BGP=1

natjson() { rc "$SOCK" -json show nat 2>/dev/null; }
extfull() { # inside address -> the external the store shows, as ip:port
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
extfor() { extfull "$1" | sed 's/:[0-9]*$//'; }
outofports() {
    natjson | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("outOfPorts", 0) or 0)
except Exception:
    print("?")
' 2>/dev/null
}
rev() { # ip:port -> subscriber
    rc "$SOCK" -json show nat reverse "$1" 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    if d.get("found"): print(d.get("subscriber",""))
except Exception:
    pass
' 2>/dev/null
}

section "Topology (a GRE branch, a CGNAT subscriber, one service behind BGP)"
nsadd $T-br; nsadd $T-sub; nsadd $T-svc
vlink ${T}u $T-br  ueth        # GRE underlay
vlink ${T}i $T-sub eth0        # CGNAT subscriber side
vlink ${T}o $T-svc eth0        # NAT outside / service side

# The branch: a Linux kernel GRE endpoint, keyed, exactly as PE1 terminates it.
innns $T-br ip addr add 172.31.213.10/24 dev ueth
innns $T-br ip link add gre-qa type gre local 172.31.213.10 remote 172.31.213.2 key 4242
innns $T-br ip addr add 10.252.0.10/24 dev gre-qa
innns $T-br ip link set gre-qa mtu 1476 up
innns $T-br ip route add 10.250.0.0/24 dev gre-qa src 10.252.0.10
innns $T-br sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null

# The CGNAT subscriber.
innns $T-sub ip addr add 10.200.0.10/27 dev eth0
innns $T-sub ip route add default via 10.200.0.1

# The service side. 10.250.0.20 is the service; bird advertises the /24 it sits
# in. The pool and the masquerade external both live on the outside interface,
# so return traffic needs no route of its own beyond the default.
innns $T-svc ip addr add 172.31.215.10/24 dev eth0
innns $T-svc ip addr add 10.250.0.20/24 dev eth0
innns $T-svc ip route add default via 172.31.215.2

cat >"$RUNDIR/bird.conf" <<EOF
router id 172.31.215.10;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol bgp teraplane {
    local as 64501;
    neighbor 172.31.215.2 as 65010;
    ipv4 { import all; export filter { if net = 10.250.0.0/24 then accept; reject; }; };
}
EOF

# The static leg exists only when there is no bird to learn the prefix from.
STATICROUTE=""
[ "$HAVE_BGP" = 1 ] || STATICROUTE="route 10.250.0.0/24 { next-hop 172.31.215.10; }"
BGPBLOCK=""
if [ "$HAVE_BGP" = 1 ]; then
    BGPBLOCK="bgp {
        local-as 65010; router-id 172.31.215.2;
        filter svc-in { permit 10.250.0.0/24; }
        filter accept { permit 0.0.0.0/0 orlonger; }
        neighbor 172.31.215.10 { peer-as 64501; import svc-in; export accept; }
    }"
fi

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}u { driver afpacket; address 172.31.213.2/24; }
    ${T}i { driver afpacket; address 10.200.0.1/27;   nat inside; }
    ${T}o { driver afpacket; address 172.31.215.2/24; nat outside; }
    gre-branch {
        tunnel { source 172.31.213.2; destination 172.31.213.10; key 4242; }
        mtu 1476; nat inside; ingress-acl gre-branch-guard;
    }
}
acl {
    filter gre-branch-guard {
        term permit-icmp  { protocol icmp; state new; action permit; }
        term permit-iperf { protocol tcp; destination-port 5201; state new; action permit; }
        term established  { state established; action permit; }
        term deny-telnet  { protocol tcp; destination-port 23; action deny; }
        default-action deny;
    }
}
nat {
    # Two rules with disjoint sources. The masquerade names its external
    # directly; the cgnat rule draws from a pool and assigns deterministically.
    masquerade gre-branch { from 10.252.0.0/24; to 172.31.215.2; }
    pool public { prefix 198.51.100.0/29; }
    cgnat wg-subscribers {
        from 10.200.0.0/27; pool public; mode deterministic;
        ports-per-subscriber 2048; max-sessions-per-subscriber 4096;
        max-ports-per-subscriber 512; filtering address-dependent;
    }
    timeouts { udp 300; icmp 60; }
}
routing {
    table main {
        route 10.252.0.0/24 { tunnel gre-branch; }
        $STATICROUTE
    }
    $BGPBLOCK
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-br  ping -c1 -W1 172.31.213.2 >/dev/null 2>&1
innns $T-sub ping -c1 -W1 10.200.0.1   >/dev/null 2>&1
innns $T-svc ping -c1 -W1 172.31.215.2 >/dev/null 2>&1

section "The legs that were never in doubt: the tunnel and the service route"
expect_show "gre-branch is configured" "$SOCK" "gre-branch" -- show tunnels
if [ "$HAVE_BGP" = 1 ]; then
    innns $T-svc bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
    bgpst() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
    for i in $(seq 1 60); do bgpst | grep -qE "ESTABLISHED" && break; sleep 0.5; done
    if bgpst | grep -qE "ESTABLISHED"; then
        pass "BGP session to the service endpoint is ESTABLISHED"
    else
        fail "no BGP session"; tail -5 "$RUNDIR/bird.log" | sed 's/^/  bird: /'
    fi
    ribtxt() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
    svcroute() { ribtxt | grep -qE "^10\.250\.0\.0/24[[:space:]]+bgp[[:space:]]"; }
    if wait_for 20 svcroute; then
        pass "10.250.0.0/24 learned over BGP, out of the NAT outside interface"
    else
        fail "10.250.0.0/24 never reached the RIB over BGP"
        ribtxt | sed 's/^/  RIB /'; tail -8 "$RUNDIR/bird.log" | sed 's/^/  bird: /' 
    fi
else
    info "bird not installed: the service prefix is routed statically, BGP assertions skipped"
fi

section "The bug: the GRE branch is masqueraded while deterministic CGNAT exists"
# This is the exact failure. Before the fix every one of these was refused and
# counted as out-of-ports, with the masquerade external at 0 ports used.
expect_ping "branch 10.252.0.10 reaches the service through the masquerade" $T-br 10.250.0.20
ext=$(extfor 10.252.0.10)
if [ "$ext" = "172.31.215.2" ]; then
    pass "the branch is translated to its masquerade external ($ext)"
else
    fail "the branch was translated to '${ext:-nothing}', want 172.31.215.2"
    rc "$SOCK" show nat 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^/  DIAG /'
fi

# Not an ICMP-only failure: TCP took the same path in the lab and failed too.
http_server $T-svc 10.250.0.20 5201 "service"
expect_http "branch reaches the service over TCP/5201" $T-br "http://10.250.0.20:5201/"

section "The ingress ACL on the tunnel is still doing its job"
for t in permit-icmp permit-iperf; do
    h=$(acl_hits "$SOCK" $t)
    [ "${h:-0}" -gt 0 ] && pass "$t matched decapsulated inner traffic ($h)" || fail "$t never matched"
done
expect_tcp_refused "branch is denied TCP/23 by the tunnel's own policy" $T-br 10.250.0.20 23
d=$(acl_hits "$SOCK" deny-telnet)
[ "${d:-0}" -gt 0 ] && pass "deny-telnet counted the blocked connection ($d)" || fail "deny-telnet never counted"

section "No allocation was refused against an empty pool"
o=$(outofports)
[ "${o:-0}" = "0" ] && pass "out-of-ports is 0" || fail "out-of-ports is $o with the pool nearly empty — the allocator is refusing work it can do"

section "The deterministic rule is untouched by the masquerade beside it"
expect_show "the assignment is reported" "$SOCK" "deterministic" -- show nat
expect_ping "subscriber 10.200.0.10 reaches the service through CGNAT" $T-sub 10.250.0.20
sext=$(extfor 10.200.0.10)
case "$sext" in
    198.51.100.*) pass "the subscriber is translated into the deterministic pool ($sext)" ;;
    *)            fail "the subscriber was translated to '${sext:-nothing}', want a 198.51.100.0/29 address" ;;
esac
# And the abuse-desk answer still works, which is the whole point of the mode.
sp=$(extfull 10.200.0.10)
case "$sp" in
    *:*) back=$(rev "$sp")
         [ "$back" = "10.200.0.10" ] && pass "show nat reverse $sp names the subscriber back" \
             || fail "show nat reverse $sp gave '${back:-nothing}', want 10.200.0.10" ;;
    *)   fail "no session with an external port to reverse" ;;
esac
# The two rules must not be sharing external ground. Both have to have
# translated for this to mean anything — two empty answers are also "different".
if [ -n "$ext" ] && [ -n "$sext" ] && [ "$ext" != "$sext" ]; then
    pass "the two rules translate behind different externals ($ext, $sext)"
else
    fail "externals are '${ext:-nothing}' and '${sext:-nothing}': not two working rules"
fi

section "Compositions that cannot work are refused at commit time, not on the wire"
# Everything above is the shape that WORKS. These are the neighbouring shapes
# that cannot, and the reason they are here is that each one used to commit
# cleanly and then drop 100% of one rule's traffic with `show nat` reporting
# out-of-ports against a pool at 0 ports used — the signature this whole lab
# exists to keep off the box. A silent dead rule is worse than a refusal.
compose() { # <nat-block> -> a full config on stdout
    cat <<CONF
system { hostname $T-v; }
interfaces {
    ${T}i { driver afpacket; address 10.200.0.1/27;   nat inside; }
    ${T}o { driver afpacket; address 172.31.215.2/24; nat outside; }
}
nat {
$1
}
routing { table main { } }
CONF
}

compose '    masquerade branch { from 10.252.0.0/24; to 198.51.100.3; }
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 10.200.0.0/27; pool public; mode deterministic; ports-per-subscriber 2048; }' >"$RUNDIR/v-masq-in-pool.conf"
expect_reject_config "a masquerade external inside the cgnat pool is refused" \
    "$RUNDIR/v-masq-in-pool.conf" "masquerade branch translates behind"

compose '    port-forward web { protocol tcp; external 198.51.100.5 port 8080; internal 10.210.0.20 port 5201; }
    pool public { prefix 198.51.100.0/29; }
    cgnat subs { from 10.200.0.0/27; pool public; mode deterministic; ports-per-subscriber 2048; }' >"$RUNDIR/v-pf-in-pool.conf"
expect_reject_config "a port-forward external inside the cgnat pool is refused" \
    "$RUNDIR/v-pf-in-pool.conf" "port-forward web also claims"

# Two deterministic rules is the sharpest one: the runner installs the first
# rule's map and ignores the second, so the second population keeps working with
# no attribution behind it at all. Nothing on the wire looks wrong.
compose '    pool p1 { prefix 198.51.100.0/29; }
    pool p2 { prefix 198.51.100.16/29; }
    cgnat a-subs { from 10.200.0.0/27; pool p1; mode deterministic; ports-per-subscriber 2048; }
    cgnat b-subs { from 10.201.0.0/27; pool p2; mode deterministic; ports-per-subscriber 2048; }' >"$RUNDIR/v-two-det.conf"
expect_reject_config "a second mode-deterministic rule is refused" \
    "$RUNDIR/v-two-det.conf" "only one rule may use mode deterministic"

# And the remedy the error recommends has to boot, or the refusal is a dead end.
compose '    pool p1 { prefix 198.51.100.0/28; }
    cgnat subs { from 10.200.0.0/27; from 10.201.0.0/27; pool p1; mode deterministic; ports-per-subscriber 2048; }' >"$RUNDIR/v-merged.conf"
expect_accept_config "the merge the error recommends (one rule, two from prefixes) boots" \
    "$RUNDIR/v-merged.conf"

section "The refusal counters do not contradict the pool gauge"
# The original bug was diagnostically invisible because the drop was charged to
# out-of-ports while every pool address reported 0 ports used. An allocator
# cannot be exhausted and empty, so if both are ever true at once, whatever
# `show nat errors` says is pointing the operator at the wrong thing.
errs=$(rc "$SOCK" -json show nat errors 2>/dev/null | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit()
for f in (d.get("failures") or []):
    if f.get("count"):
        print("%s=%d" % (f.get("reason"), f["count"]))
' 2>/dev/null)
if [ -z "$errs" ]; then
    pass "no refusals of any kind on a working composition"
else
    fail "refusals on a working composition: $errs"
fi
# The reason exists and is named, so an operator grepping for it finds it.
expect_show "a deterministic-ground refusal reason is reported" "$SOCK" "deterministic-ground" -- show nat errors

section "No panics"
grep -q "panic" "$RUNDIR/$T.sock.log" && fail "panic in the daemon log" || pass "no panics"

finish
