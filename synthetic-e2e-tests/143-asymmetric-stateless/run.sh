#!/usr/bin/env bash
# 143 — stateless forwarding survives an asymmetric path. The forward direction (hostA -> server)
# leaves teraplane on one interface; the return (server -> hostA) comes back on a DIFFERENT interface,
# because the server routes replies out its second link. A stateless router forwards each direction
# independently, so the flow completes - whereas a stateful middlebox (masquerade NAT, a stateful
# firewall) would drop the return that never traversed the forward interface. This pins that teraplane's
# plain routing + stateless ACLs are path-symmetry-independent.
#
#   hostA 10.0.0.10 ─ e143a teraplane ─ e143f 192.168.1.1 ─┐ server D (10.50.0.10)  [forward path]
#                                   e143r 192.168.2.1 ─┘ D routes replies via .2.1  [return path]
source "$(dirname "$0")/../lib/common.sh"
T=e143
SOCK="$RUNDIR/$T.sock"

section "Topology (server dual-homed; replies take the other link)"
nsadd $T-a; nsadd $T-d
vlink ${T}a $T-a eth0
vlink ${T}f $T-d ethF
vlink ${T}r $T-d ethR
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-d ip addr add 192.168.1.2/24 dev ethF
innns $T-d ip addr add 192.168.2.2/24 dev ethR
innns $T-d ip addr add 10.50.0.10/24 dev ethF
# the crux: the server sends replies to hostA out its SECOND link (asymmetry)
innns $T-d ip route add 10.0.0.0/24 via 192.168.2.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
}
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        ingress-acl a-in;
    }
    ${T}f {
        driver afpacket;
        address 192.168.1.1/24;
    }
    ${T}r {
        driver afpacket;
        address 192.168.2.1/24;
        ingress-acl r-in;
    }
}
acl {
    filter a-in {
        default-action permit;
    }
    filter r-in {
        default-action permit;
    }
}
routing {
    table main {
        route 10.50.0.0/24 {
            next-hop 192.168.1.2;
        }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-a ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-d ping -c1 -W1 192.168.1.1 >/dev/null 2>&1; innns $T-d ping -c1 -W1 192.168.2.1 >/dev/null 2>&1

section "the asymmetric flow completes end to end"
expect_ping "hostA -> server 10.50.0.10 (forward one way, return the other)" $T-a 10.50.0.10
http_server $T-d 10.50.0.10 80 "asym-srv"
expect_http "hostA -> server:80 over the asymmetric path" $T-a "http://10.50.0.10/"

section "the two directions really do use different interfaces"
CAPF="$RUNDIR/fwd.pcap"; CAPR="$RUNDIR/ret.pcap"
ip netns exec $T-d tcpdump -ln -i ethF -w "$CAPF" "icmp" >/dev/null 2>&1 & QF=$!
ip netns exec $T-d tcpdump -ln -i ethR -w "$CAPR" "icmp" >/dev/null 2>&1 & QR=$!
sleep 0.4
innns $T-a ping -c3 -i0.3 -W2 10.50.0.10 >/dev/null 2>&1
sleep 0.5; kill $QF $QR 2>/dev/null; wait $QF $QR 2>/dev/null
pcap_has "forward requests (10.0.0.10 -> 10.50.0.10) arrive on the server's F link" "$CAPF" "10\.0\.0\.10 > 10\.50\.0\.10"
pcap_has "the server sends replies out its R link (asymmetric return)"            "$CAPR" "10\.50\.0\.10 > 10\.0\.0\.10"

section "sanity"
expect_ping "the asymmetric flow still works after the captures" $T-a 10.50.0.10
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
