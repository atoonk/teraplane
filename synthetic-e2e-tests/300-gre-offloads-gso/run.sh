#!/usr/bin/env bash
# 300 — TSO/GSO super-frames through a GRE tunnel (software segmentation).
# The host links keep their offloads ON, so hosts hand the daemons coalesced
# TSO super-frames. A super-frame cannot ride a GRE tunnel whole, and PMTUD
# cannot stop the sender's TSO, so the daemon must software-segment at the
# tunnel: bulk TCP through the tunnel must run at real throughput (it crawls
# at ~Mbit/s without segmentation), the gso-segmented counter must move, and
# a UDP_SEGMENT (UDP GSO) flow must arrive complete.
#
#   hostA 10.0.0.10 ─ gA ═══ GRE over 192.168.100.0/24 ═══ gB ─ hostB 10.1.0.10
source "$(dirname "$0")/../lib/common.sh"
T=e300
SA="$RUNDIR/a.sock"; SB="$RUNDIR/b.sock"

section "Topology (offloads stay ON on the host links)"
nsadd $T-ha; nsadd $T-hb
# host links built by hand: vlink would turn checksum offloads off, which
# disables TSO — the whole point here is that hosts send super-frames.
for side in ha hb; do
	ip link del ${T}$side 2>/dev/null
	ip link add ${T}$side type veth peer name eth0 netns $T-$side
	ip link set ${T}$side up
	innns $T-$side ip link set eth0 up
	innns $T-$side ip link set lo up
	innns $T-$side ethtool -K eth0 tso on gso on gro on >/dev/null 2>&1
	_LINK+=(${T}$side)
done
# underlay (daemon-to-daemon): offloads off, like every other scenario — the
# daemons emit ordinary wire-sized GRE packets here.
ip link del ${T}ua 2>/dev/null
ip link add ${T}ua type veth peer name ${T}ub
ip link set ${T}ua up; ip link set ${T}ub up
ethtool -K ${T}ua tx off rx off >/dev/null 2>&1; ethtool -K ${T}ub tx off rx off >/dev/null 2>&1
_LINK+=(${T}ua)

innns $T-ha ip addr add 10.0.0.10/24 dev eth0
innns $T-ha ip route add default via 10.0.0.1
innns $T-hb ip addr add 10.1.0.10/24 dev eth0
innns $T-hb ip route add default via 10.1.0.1

cat >"$RUNDIR/a.conf" <<EOF
system { hostname ${T}-a; }
interfaces {
    ${T}ua { driver afpacket; address 192.168.100.1/24; }
    ${T}ha { driver afpacket; address 10.0.0.1/24; }
    gre0   { tunnel { source 192.168.100.1; destination 192.168.100.2; } mtu 1400; }
}
routing { table main { route 10.1.0.0/24 { tunnel gre0; } } }
EOF
cat >"$RUNDIR/b.conf" <<EOF
system { hostname ${T}-b; }
interfaces {
    ${T}ub { driver afpacket; address 192.168.100.2/24; }
    ${T}hb { driver afpacket; address 10.1.0.1/24; }
    gre0   { tunnel { source 192.168.100.2; destination 192.168.100.1; } mtu 1400; }
}
routing { table main { route 10.0.0.0/24 { tunnel gre0; } } }
EOF
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "teraplane A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "teraplane B start"; finish; exit 1; }

expect_ping "hostA -> hostB (v4 over GRE)" $T-ha 10.1.0.10

section "Bulk TCP through the tunnel with TSO on (32 MB, must not crawl)"
SIZE=$((32 * 1024 * 1024))
innns $T-hb python3 - "$SIZE" >"$RUNDIR/tcp-rx.out" 2>&1 <<'PYEOF' &
import socket, sys
want = int(sys.argv[1])
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.1.0.10", 5301)); s.listen(1); s.settimeout(30)
c, _ = s.accept(); c.settimeout(30)
got = 0
while got < want:
    b = c.recv(1 << 20)
    if not b: break
    got += len(b)
print("received", got)
PYEOF
RXPID=$!
sleep 0.5
TCP_OUT=$(innns $T-ha timeout 25 python3 - "$SIZE" <<'PYEOF'
import socket, sys, time
size = int(sys.argv[1])
buf = bytes(1 << 20)
s = socket.create_connection(("10.1.0.10", 5301), timeout=10)
t0 = time.time()
sent = 0
while sent < size:
    s.sendall(buf); sent += len(buf)
s.close()
dt = time.time() - t0
print(f"sent {sent} bytes in {dt:.2f}s = {sent*8/dt/1e6:.0f} Mbit/s")
PYEOF
)
RC=$?
wait $RXPID 2>/dev/null
echo "  sender:   $TCP_OUT"
echo "  receiver: $(cat "$RUNDIR/tcp-rx.out")"
if [ $RC -ne 0 ]; then
	fail "bulk TCP did not complete in 25s (TSO super-frames crawling through the tunnel?)"
else
	pass "bulk TCP completed with offloads on ($TCP_OUT)"
fi
grep -q "received $SIZE" "$RUNDIR/tcp-rx.out" && pass "receiver got every byte" || fail "receiver short: $(cat "$RUNDIR/tcp-rx.out")"
MBIT=$(echo "$TCP_OUT" | grep -oE '[0-9]+ Mbit/s' | grep -oE '[0-9]+')
if [ -n "$MBIT" ] && [ "$MBIT" -ge 100 ]; then
	pass "throughput ${MBIT} Mbit/s (>= 100; segmentation, not PMTUD crawl)"
else
	fail "throughput ${MBIT:-?} Mbit/s below the 100 Mbit/s floor"
fi

section "The tunnel-side daemon software-segmented super-frames"
expect_show "gA counters show gso segmented > 0" "$SA" "gso segmented\s+[1-9]" -- show counters
if rc "$SA" show counters 2>/dev/null | grep -q "gso drop bad-frame"; then
	fail "gA reports gso bad-frame drops"
else
	pass "no gso bad-frame drops on gA"
fi

section "UDP GSO (UDP_SEGMENT) through the tunnel arrives complete"
uso_as_told "$SA.log" $T-ha eth0
UDP_TOTAL=$((20 * 60000))
innns $T-hb python3 - "$UDP_TOTAL" >"$RUNDIR/udp-rx.out" 2>&1 <<'PYEOF' &
import socket, sys
want = int(sys.argv[1])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.1.0.10", 5302)); s.settimeout(10)
got = pkts = 0
try:
    while got < want:
        b = s.recv(65535); got += len(b); pkts += 1
except socket.timeout:
    pass
print("received", got, "bytes in", pkts, "datagrams")
PYEOF
URXPID=$!
sleep 0.5
innns $T-ha python3 - <<'PYEOF'
import socket, time
UDP_SEGMENT = 103  # linux/udp.h sockopt: kernel-splits one send into MTU datagrams
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_UDP, UDP_SEGMENT, 1200)
s.connect(("10.1.0.10", 5302))
payload = bytes(60000)  # 50 x 1200-byte datagrams per send
for _ in range(20):
    s.send(payload)
    time.sleep(0.02)  # pace: afpacket rings dislike unpaced bursts
PYEOF
wait $URXPID 2>/dev/null
echo "  receiver: $(cat "$RUNDIR/udp-rx.out")"
grep -q "received $UDP_TOTAL bytes in 1000 datagrams" "$RUNDIR/udp-rx.out" \
	&& pass "all 1000 UDP_SEGMENT datagrams arrived intact" \
	|| fail "UDP GSO delivery short: $(cat "$RUNDIR/udp-rx.out")"

if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gA panics nonzero"; else pass "gA panics counter is zero"; fi
if rc "$SB" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "gB panics nonzero"; else pass "gB panics counter is zero"; fi

finish
