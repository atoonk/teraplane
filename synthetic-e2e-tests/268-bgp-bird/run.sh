#!/usr/bin/env bash
# 268 - embedded BGP peering with a real external speaker (BIRD), over a dataplane
# IP, all userspace. teraplane runs GoBGP on the host stack (gVisor netstack) bound to
# its OWN dataplane address 10.0.0.1; BIRD in a netns peers with it from 10.0.0.10
# and advertises a prefix. We assert the session reaches ESTABLISHED, teraplane learns
# the route into its RIB as the "bgp" source, installs it in the FIB, and actually
# FORWARDS traffic to it from a second host. Then BIRD withdraws (session down) and
# teraplane drops the route. This is the wire proof that dataplane-IP BGP works end to
# end against a standards-compliant peer, not just a self-originated path.
#
# It runs with `redistribute connected` on, so the speaker holds ITS OWN paths in
# the same best-path table it learns into -- see the config below.
#
#   peer/BIRD 10.0.0.10 (owns 192.0.2.1) --veth-- e268i 10.0.0.1 (teraplane + GoBGP)
#                                                  e268j 10.0.1.1 --veth-- client 10.0.1.10
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e268
SOCK="$RUNDIR/$T.sock"

section "Topology: a BIRD peer, teraplane (host stack + BGP), and a client behind teraplane"
nsadd $T-r          # the routing peer (runs BIRD)
nsadd $T-c          # a client behind teraplane, to prove the learned route forwards
vlink ${T}i $T-r eth0
vlink ${T}j $T-c eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip addr add 192.0.2.1/24 dev eth0     # the peer owns the prefix it advertises
innns $T-r ip route add default via 10.0.0.1
innns $T-c ip addr add 10.0.1.10/24 dev eth0
innns $T-c ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        # Redistribution is ON while this router also LEARNS -- the combination
        # that broke, and that neither this lab nor 277 used to cover: 277
        # redistributes to a peer that advertises nothing back, this one learned
        # from a peer while originating nothing. Redistributed prefixes sit in
        # the speaker's own best-path table carrying the unspecified next-hop
        # (per-session next-hop-self), and importing one of those back as if a
        # peer had sent it made the RIB refuse the batch -- taking the route
        # BELOW, learned from BIRD, down with it. Note the neighbor has no
        # export filter, so nothing new goes on the wire and every assertion
        # after this point is unchanged: the fault was on the import side.
        redistribute connected;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
    }
}
EOF

# BIRD: peer with teraplane from 10.0.0.10, and advertise the connected 192.0.2.0/24
# (a direct route off eth0) with next-hop self (eBGP default).
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
log stderr all;
protocol device { }
protocol direct {
    ipv4;
    interface "eth0";
}
protocol bgp teraplane {
    local 10.0.0.10 as 65010;
    neighbor 10.0.0.1 as 65001;
    ipv4 {
        import all;
        export filter { if net = 192.0.2.0/24 then accept; reject; };
    };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1   # warm ARP both ways
innns $T-c ping -c1 -W1 10.0.1.1 >/dev/null 2>&1

section "start BIRD in the peer namespace"
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 &
_PIDS+=($!)   # tracked so cleanup kills it
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
for i in $(seq 1 20); do [ -S "$RUNDIR/bird.ctl" ] && break; sleep 0.2; done
[ -S "$RUNDIR/bird.ctl" ] && pass "BIRD is up (control socket present)" || fail "BIRD did not start"

section "the BGP session reaches ESTABLISHED (over the dataplane IP, on the host stack)"
EST=""
for i in $(seq 1 60); do   # BGP connect-retry + open/keepalive can take a few seconds
	if rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qiE "10\.0\.0\.10.*ESTABLISHED"; then
		EST=1; break
	fi
	sleep 0.5
done
[ -n "$EST" ] && pass "neighbor 10.0.0.10 is ESTABLISHED" || { fail "session never established"; rc "$SOCK" show bgp 2>/dev/null; sed 's/^/    bird: /' "$RUNDIR/bird.log" | tail -15; }

section "teraplane LEARNS the advertised prefix into the RIB as the bgp source"
ribhas() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "$1"; }
LEARNED=""
for i in $(seq 1 40); do
	if ribhas "^192\.0\.2\.0/24[[:space:]]+bgp[[:space:]]" >/dev/null; then LEARNED=1; break; fi
	sleep 0.25
done
if [ -n "$LEARNED" ]; then
	pass "192.0.2.0/24 present in the RIB with source bgp"
	ribhas "^192\.0\.2\.0/24[[:space:]]+bgp" | grep -qE "10\.0\.0\.10" \
		&& pass "learned next-hop is the BIRD peer 10.0.0.10" || fail "wrong/absent next-hop for the learned route"
	ribhas "^192\.0\.2\.0/24[[:space:]]+bgp" | grep -qiE "selected|active|installed|\*" \
		&& pass "the bgp route is selected (best) in the RIB" || info "RIB status column: $(ribhas '^192\.0\.2\.0/24[[:space:]]+bgp')"
else
	fail "192.0.2.0/24 never appeared in the RIB as a bgp route"
	rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^/    rib: /'
fi

section "the learned route is installed in the FIB (resolved, via the peer)"
if rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^192\.0\.2\.0/24" | grep -qE "10\.0\.0\.10"; then
	pass "192.0.2.0/24 is in the FIB via 10.0.0.10"
else
	fail "192.0.2.0/24 not installed in the FIB"
	rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | sed 's/^/    fib: /'
fi

section "DATA PLANE: the client forwards to the BGP-learned prefix through teraplane"
# client 10.0.1.10 -> 192.0.2.1: teraplane resolves via the BGP route (nh 10.0.0.10),
# forwards out e268i to the BIRD host, which owns 192.0.2.1 and replies.
expect_ping "client -> 192.0.2.1 (routed by the BGP-learned prefix)" $T-c 192.0.2.1

section "WITHDRAW: BIRD tears the session down, teraplane drops the learned route"
BIRDC disable teraplane >/dev/null
GONE=""
for i in $(seq 1 40); do
	if ! ribhas "^192\.0\.2\.0/24[[:space:]]+bgp[[:space:]]" >/dev/null; then GONE=1; break; fi
	sleep 0.25
done
[ -n "$GONE" ] && pass "192.0.2.0/24 withdrawn from the RIB after the session dropped" || fail "learned route lingered after withdrawal"
if rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "10\.0\.0\.10" | grep -qiE "ESTABLISHED"; then
	fail "session still ESTABLISHED after disable"
else
	pass "the neighbor is no longer ESTABLISHED"
fi

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy alongside BGP" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
