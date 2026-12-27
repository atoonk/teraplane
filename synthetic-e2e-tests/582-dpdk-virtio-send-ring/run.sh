#!/usr/bin/env bash
# 582 - A dpdk port on virtio goes on sending when its send ring has been full.
#
#   [client 10.9.0.2] -- e582c (afpacket) 10.9.0.1/24
#        Teraplane  dv0 (dpdk, net_virtio_user) 10.0.1.1/24 == vhost-net == e582v [host 10.0.1.10]
#
# The virtio driver gives sent buffers back only when it is offered more
# packets. With a ring as deep as the 1024 descriptors Teraplane asks for, a
# port that stops offering when the ring is full never sends again. So a UDP
# burst faster than vhost-net takes it, of which much more than one ring must
# arrive, three times, and then pings that have to be answered.
#
# Needs a binary built with the dpdk tag (E2E_TAGS=dpdk) and /dev/vhost-net;
# without one of them this lab SKIPs (77).
source "$(dirname "$0")/../lib/common.sh"
T=e582
SOCK="$RUNDIR/$T.sock"
PINGS=1000
MUST=10240 # packets of a burst that must arrive: ten times the ring

if ! "$TERAPLANE" -drivers 2>/dev/null | grep -qx dpdk; then
	echo "SKIP: teraplane was built without the dpdk driver (make build DPDK=1 / E2E_TAGS=dpdk)"
	exit "$E2E_SKIP"
fi
modprobe vhost_net 2>/dev/null
for f in /dev/vhost-net /dev/net/tun; do
	[ -c "$f" ] || { echo "SKIP: no $f on this host"; exit "$E2E_SKIP"; }
done

section "Topology (dv0 is virtio; vhost-net makes the interface at its other end)"
nsadd $T-c; nsadd $T-h
vlink ${T}c $T-c eth0
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
cat >"$RUNDIR/teraplane.conf" <<EOC
system {
    hostname $T; dpdk { hugepages off; memory 256; }
    metrics { listen 127.0.0.1; port 19582; }
}
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    dv0   { driver dpdk; dpdk { device "net_virtio_user0,path=/dev/vhost-net,iface=${T}v,queues=1,queue_size=1024"; } address 10.0.1.1/24; }
}
routing { table main { } }
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
grep -q 'dpdk via packetio.*interface=dv0.*driver=net_virtio_user' "$LASTLOG" && pass "dv0 opened as net_virtio_user" || fail "dv0 did not open as net_virtio_user"
ip link set ${T}v netns $T-h || { fail "vhost-net made no interface ${T}v"; finish; exit 1; }
innns $T-h ip addr add 10.0.1.10/24 dev ${T}v
innns $T-h ip link set ${T}v up
innns $T-h ip route add default via 10.0.1.1

section "A burst fills the send ring, and the port goes on sending"
expect_ping "the host behind dv0 answers" $T-c 10.0.1.10
rx() { innns $T-h cat /sys/class/net/${T}v/statistics/rx_packets; }
for round in 1 2 3; do
	before=$(rx); sent=
	sent=$(innns $T-c python3 - <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.connect(("10.0.1.10", 9))
n, end = 0, time.time() + 2
while time.time() < end:
    try: s.send(bytes(18)); n += 1
    except ConnectionRefusedError: pass  # the host has no listener and says so
print(n)
PY
	) || fail "burst $round: the sender failed"
	sleep 0.5
	n=$(($(rx) - before))
	[ "${sent:-0}" -ge $MUST ] && [ "$n" -ge $MUST ] && pass "burst $round: the host got $n of ${sent:-0} packets, at least $MUST wanted" ||
		fail "burst $round: the host got $n of ${sent:-0} packets, want at least $MUST sent and received"
done
got=$(innns $T-c ping -q -i 0.002 -W 1 -c $PINGS 10.0.1.10 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p')
[ "${got:-0}" -ge $((PINGS * 99 / 100)) ] && pass "then $got of $PINGS pings are answered" || fail "then ${got:-0} of $PINGS pings are answered: dv0 stopped sending"

section "sanity"
failed=$(curl -s -m 5 "http://127.0.0.1:19582/metrics" | sed -n 's/^teraplane_interface_failed_queues{interface="dv0"} //p')
[ "$failed" = 0 ] && pass "dv0 reports 0 failed queues" || fail "dv0 reports '$failed' failed queues, want 0"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	echo "$c" | grep -qiE "panic.*[1-9]" && fail "panics nonzero" || pass "panics counter is zero"
else
	fail "show counters failed"
fi
finish
