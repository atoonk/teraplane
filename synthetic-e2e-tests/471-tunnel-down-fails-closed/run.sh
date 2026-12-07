#!/usr/bin/env bash
# 471 — A WireGuard tunnel with no running device fails closed.
#
# The node behind wg0 cannot start (its key file is missing). What the router
# then does with a packet routed into wg0 is the whole test:
#
#   * a destination on wg0's connected subnet (10.9.0.2), and
#   * a destination behind a `tunnel wg0` static (10.77.0.1), with a default
#     route beside it that would carry the packet if the static were not there.
#
# Both must be dropped and counted as tunnel-down, and neither may appear on
# the wire unencrypted. Two defects made them appear:
#
#   * The tunnel splitter handed a packet for a tunnel with no device to the
#     physical port. With one physical interface and more than one queue each
#     worker writes to the raw port, which transmits what it is given: the
#     inner packet left the NIC in the clear.
#   * A tunnel route was withdrawn while its node was down, so the packet
#     followed the covering route, here the default, in the clear.
#
# Then the key file appears and a commit starts the node: the router now
# speaks WireGuard to the peer endpoint, and the ping is still not in the clear.
#
#   host e471-h 10.0.0.10 ─ e471a ═ [teraplane: 10.0.0.1 (afxdp, 2 queues) | wg0 10.9.0.1]
source "$(dirname "$0")/../lib/common.sh"
T=e471
SOCK="$RUNDIR/$T.sock"
Q=2

key() { python3 -c "import os,base64;print(base64.b64encode(os.urandom(32)).decode())"; }
# drops <name>: the value of one drop counter, 0 when it is absent.
drops() { rc "$SOCK" show counters 2>/dev/null | awk -v n="$1" '$1=="drop" && $2==n {v=$3} END{print v+0}'; }

section "Topology (one AF_XDP interface with $Q queues, a host behind it)"
nsadd $T-h
ip link add ${T}a numrxqueues $Q numtxqueues $Q type veth peer name ${T}a-p 2>/dev/null; _LINK+=(${T}a)
ip link set ${T}a-p netns $T-h name eth0
ethtool -K ${T}a tx off rx off >/dev/null 2>&1; innns $T-h ethtool -K eth0 tx off rx off >/dev/null 2>&1
ip link set ${T}a up; innns $T-h ip link set eth0 up
innns $T-h ip addr add 10.0.0.10/24 dev eth0; innns $T-h ip route add default via 10.0.0.1

KEYF="$RUNDIR/router.key"   # does not exist yet: the node cannot start
PEER_PUB=$(key)
cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afxdp; generic; queues $Q; address 10.0.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key-file $KEYF;
            listen-port 51820;
            listen-address 10.0.0.1;
            peer far { public-key $PEER_PUB; endpoint 10.0.0.10:51821; allowed-ips [ 10.9.0.2/32 10.77.0.0/24 ]; }
        }
        address 10.9.0.1/24;
    }
}
routing { table main {
    route 0.0.0.0/0 { next-hop 10.0.0.10; }
    route 10.77.0.0/24 { tunnel wg0; }
} }
CONF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "The rig: $Q workers, the gateway answers, the node is down"
nw=$(rc "$SOCK" show workers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE '^[0-9]')
[ "${nw:-0}" -eq "$Q" ] && pass "$Q workers (each writes to its own queue of the port)" || fail "expected $Q workers, got $nw"
expect_ping "the host reaches the gateway 10.0.0.1" $T-h 10.0.0.1
# The node that did not start is not only in the log: `status` reports it,
# as it would after a commit that failed to start it.
expect_show "status reports the node that did not start at boot" "$SOCK" "DEGRADED.*boot: a wireguard node did not start.*wg0" -- status
# Positive control for the capture: a packet that IS forwarded back out of the
# interface (the default route) must be seen by it, or "nothing on the wire"
# below proves nothing.
CAP0="$RUNDIR/ctl.pcap"; capture $T-h eth0 "-Q in icmp" "$CAP0"
innns $T-h ping -c3 -i 0.2 -W1 198.51.100.7 >/dev/null 2>&1
stop_capture
pcap_has "the capture sees a packet the router sends back out (default route)" "$CAP0" "> 198\.51\.100\.7: ICMP echo request"

section "Node down: nothing routed into wg0 reaches the wire"
before=$(drops tunnel-down)
CAP1="$RUNDIR/down.pcap"; capture $T-h eth0 "-Q in" "$CAP1"
innns $T-h ping -c5 -i 0.2 -W1 10.9.0.2  >/dev/null 2>&1
innns $T-h ping -c5 -i 0.2 -W1 10.77.0.1 >/dev/null 2>&1
stop_capture
pcap_lacks "no cleartext for wg0's connected subnet (10.9.0.2)" "$CAP1" "> 10\.9\.0\.2: ICMP echo request"
pcap_lacks "no cleartext for the tunnel route (10.77.0.1): it does not fall to the default route" "$CAP1" "> 10\.77\.0\.1: ICMP echo request"
after=$(drops tunnel-down)
info "tunnel-down: $before -> $after"
[ $((after - before)) -ge 10 ] && pass "all ten packets were dropped as tunnel-down" \
    || fail "tunnel-down counted $((after - before)) of 10 packets"
expect_show "the tunnel route is in the RIB with the node down" "$SOCK" "10\.77\.0\.0/24.*tunnel wg0" -- show rib

section "The key appears and a commit starts the node"
key >"$KEYF"; chmod 600 "$KEYF"
# The capture starts before the commit: with a keepalive set the node sends its
# handshake initiation the moment it comes up, and retries only 5 s later.
CAP2="$RUNDIR/up.pcap"; capture $T-h eth0 "-Q in" "$CAP2"
expect_ok "set a keepalive on the peer" rc "$SOCK" set interfaces wg0 wireguard peer far persistent-keepalive 5
expect_ok "commit" rc "$SOCK" commit -comment start-node
mid=$(drops tunnel-down)
innns $T-h ping -c10 -i 0.3 -W1 10.77.0.1 >/dev/null 2>&1
stop_capture
pcap_has   "the router speaks WireGuard to the peer endpoint" "$CAP2" "10\.0\.0\.1\.51820 > 10\.0\.0\.10\.51821: UDP"
pcap_lacks "and the ping is still not in the clear" "$CAP2" "> 10\.77\.0\.1: ICMP echo request"
end=$(drops tunnel-down)
[ "$end" -eq "$mid" ] && pass "tunnel-down no longer counts (the node takes the packets)" \
    || fail "tunnel-down still counting with the node up: $mid -> $end"

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "no worker panic"; fi
finish
