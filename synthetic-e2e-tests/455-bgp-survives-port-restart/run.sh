#!/usr/bin/env bash
# 455 - native BGP survives a port-restart commit.
#
# A commit that restarts the ports (here a port added) builds a fresh
# runner. The userspace host stack that terminates GoBGP keeps running across
# that, but its attachment lives in each worker's Dataplane, and restartRunner
# replayed tailscale, wireguard and linux-cp onto the new runner and never the
# host stack. Every frame for a router address then counted as drop
# local-delivery: the session ran into its hold timer, and no new session could
# ever connect (the SYNs were dropped too) until the daemon was restarted. The
# docs walk of how-to/wireguard-site-to-site found it: the page's own ACL
# commit took the BGP-over-tunnel session down for good. (A first filter was a
# port restart then. It is a live change now, lab 491, so this lab restarts
# the ports by adding one.)
#
# Same topology as 268 (BIRD peer, teraplane + GoBGP, a client behind teraplane).
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e455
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
acl { filter allow-all { default-action permit; term any { action permit; } } }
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


section "the BGP session reaches ESTABLISHED before the restart"
established() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qiE "10\.0\.0\.10.*ESTABLISHED"; }
wait_est() { for i in $(seq 1 "$1"); do established && return 0; sleep 0.5; done; return 1; }
wait_est 60 && pass "neighbor 10.0.0.10 is ESTABLISHED" || { fail "session never established"; sed 's/^/    bird: /' "$RUNDIR/bird.log" | tail -15; finish; exit 1; }
for i in $(seq 1 40); do rc "$SOCK" show routes 2>/dev/null | grep -qE "^192\.0\.2\.0/24" && break; sleep 0.25; done
expect_ping "client -> 192.0.2.1 before the restart" $T-c 192.0.2.1

section "a port-restart commit (a port is added)"
ip link add ${T}x type veth peer name ${T}xb; ip link set ${T}x up; ip link set ${T}xb up
_LINK+=("${T}x")
rc "$SOCK" set interfaces ${T}x driver afpacket >/dev/null 2>&1
rc "$SOCK" set interfaces ${T}x address 10.0.9.1/24 >/dev/null 2>&1
PLAN=$(rc "$SOCK" show diff 2>&1)
echo "$PLAN" | grep -qi "port restart" && pass "the plan labels it a port restart" \
	|| { fail "expected a port-restart plan"; echo "$PLAN" | sed 's/^/    plan: /'; }
rc "$SOCK" commit >/dev/null 2>&1 && pass "commit applied" || fail "commit failed"

section "the router's own address is still delivered to the host stack"
# A TCP connect to the BGP port from the peer: the host stack answers it only
# if the new workers punt router-address frames to it.
CONN=""
for i in $(seq 1 20); do
	if innns $T-r timeout 2 bash -c 'exec 3<>/dev/tcp/10.0.0.1/179' 2>/dev/null; then CONN=1; break; fi
	sleep 0.5
done
[ -n "$CONN" ] && pass "TCP connect to 10.0.0.1:179 succeeds after the restart" \
	|| fail "TCP connect to 10.0.0.1:179 fails after the restart (host stack detached)"

section "a fresh session establishes after the restart"
# Judged from BIRD's side: teraplane's own view can still read ESTABLISHED for a
# session the peer already tore down, until its hold timer runs out.
bird_est() { BIRDC show protocols teraplane | grep -qE "teraplane .*Established"; }
BIRDC restart teraplane >/dev/null
GONE=""; for i in $(seq 1 20); do bird_est || { GONE=1; break; }; sleep 0.25; done
[ -n "$GONE" ] && pass "BIRD dropped the old session" || info "BIRD never left Established after restart"
UP=""; for i in $(seq 1 90); do bird_est && { UP=1; break; }; sleep 0.5; done
[ -n "$UP" ] && pass "a fresh session ESTABLISHED (BIRD's view) after the port restart" \
	|| { fail "no fresh session after the port restart (BIRD's view)"; BIRDC show protocols all teraplane | sed 's/^/    bird: /' | head -12; }
for i in $(seq 1 40); do rc "$SOCK" show routes 2>/dev/null | grep -qE "^192\.0\.2\.0/24" && break; sleep 0.25; done
expect_ping "client -> 192.0.2.1 after the restart (route relearned)" $T-c 192.0.2.1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
