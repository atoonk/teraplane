#!/usr/bin/env bash
# 484 - the low-latency AF_PACKET receive ring, the default for a single-worker
# AF_PACKET port, and its off switch (TERAPLANE_AFPACKET_LOW_LATENCY=0).
#
# The block ring hands packets to the worker a block at a time, and a block
# can be a millisecond old: a round trip through one router crosses four of
# them and measures 3 to 4 ms on veths. The low-latency ring wakes the worker
# per packet, and a receive hold (internal/pktio/rxhold_linux.go) puts the
# batching back for a port under load. This lab checks both halves on the
# shape a Kubernetes node runs: configured ports plus a hot-plugged one.
#
#   1. the mode is on with nothing set: the log says so and the sockets show it
#   2. a round trip is well under a millisecond, through configured ports and
#      through a hot-plugged one
#   3. bulk TCP arrives whole, including from a pod that keeps its offloads:
#      its segmentation super-frames do not fit a ring slot, stay on the
#      socket and are read from there
#   4. under a UDP stream over the hold's rate the busy port is held, the
#      stream is delivered, and a quiet port's round trip stays fast
#   5. a port restart (config commit) keeps the mode on every port
#   6. TERAPLANE_AFPACKET_LOW_LATENCY=0 puts every port back on the block ring
#
#   hostA 10.0.0.2 --e484a[cfg]-- teraplane --e484b[cfg]-- hostB 10.1.0.2
#                                    \-- pod1 (hot-plugged, 10.200.1.1/30, peer .2)
source "$(dirname "$0")/../lib/common.sh"
T=e484
SOCK="$RUNDIR/$T.sock"
for tool in iperf3 ss python3; do
	command -v $tool >/dev/null || { echo "SKIP: no $tool on this box"; exit $E2E_SKIP; }
done

section "Topology: two configured interfaces and one hot-plugged port"
nsadd $T-a; vlink ${T}a $T-a eth0; innns $T-a ip addr add 10.0.0.2/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.1.0.2/24 dev eth0; innns $T-b ip route add default via 10.1.0.1
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
# Nothing set: this lab is the proof of what the default is. A caller's own
# setting (a sweep comparing the two rings) must not decide it.
unset TERAPLANE_AFPACKET_LOW_LATENCY
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
ip link set ${T}a arp off 2>/dev/null; ip link set ${T}b arp off 2>/dev/null
# The pod's veth keeps its offloads, as the CNI plugin leaves a pod's: its TCP
# reaches the daemon as segmentation super-frames, far larger than a ring slot.
# (vlink turns the offloads off, so hostA and hostB send MTU-sized packets.)
nsadd $T-p1
ip link del ${T}p1 2>/dev/null
ip link add ${T}p1 type veth peer name eth0 netns $T-p1; _LINK+=(${T}p1)
ip link set ${T}p1 up; ip link set ${T}p1 arp off 2>/dev/null; ip -n $T-p1 link set eth0 up
innns $T-p1 ip addr add 10.200.1.2/30 dev eth0; innns $T-p1 ip route add default via 10.200.1.1
api "$SOCK" -X POST http://teraplane/v1/ports/${T}p1 -d '{"address":"10.200.1.1/30"}' >/dev/null

# rtt <ns> <dst> [count] : average round trip in ms, empty when ping failed
rtt() {
	innns "$1" ping -c 3 -i 0.2 -W 1 -q "$2" >/dev/null 2>&1 # neighbours, both ways
	innns "$1" ping -c "${3:-200}" -i 0.005 -W 1 -q "$2" 2>/dev/null | awk -F'[=/ ]+' '/^rtt|^round-trip/ { print $7 }'
}
# under <value> <limit> : numeric value < limit (false when the value is empty)
under() { [ -n "$1" ] && awk -v v="$1" -v l="$2" 'BEGIN { exit !(v < l) }'; }
# low_sockets <ifname> : this daemon's packet sockets on the interface that
# are on the low-latency ring. ss prints ver:1 for TPACKET_V2 and the copy
# threshold the mode sets; the default ring is ver:2 with cpy_thresh:0.
low_sockets() {
	ss -0 -H -e -i -p 2>/dev/null | awk -v dev="$1" -v pid="pid=$LASTPID," '
		/^p_/ { mine = (index($0, ":" dev " ") || $0 ~ (":" dev "$")) && index($0, pid) }
		mine && /ver:1/ && /cpy_thresh:1/ { n++ }
		END { print n + 0 }'
}
# block_sockets <ifname> : the same count for the block ring (TPACKET_V3).
block_sockets() {
	ss -0 -H -e -i -p 2>/dev/null | awk -v dev="$1" -v pid="pid=$LASTPID," '
		/^p_/ { mine = (index($0, ":" dev " ") || $0 ~ (":" dev "$")) && index($0, pid) }
		mine && /ver:2/ { n++ }
		END { print n + 0 }'
}

section "1. the mode is on with nothing set"
grep -q 'afpacket low-latency receive (default.*ring=true' "$LASTLOG" \
	&& pass "the startup log reports the low-latency ring as the default" || fail "no low-latency line in the startup log"
if grep -q 'low-latency receive ring did not open' "$LASTLOG"; then fail "a port fell back to the default ring: $(grep 'did not open' "$LASTLOG" | head -1)"; else pass "no port fell back to the default ring"; fi
for dev in ${T}a ${T}b ${T}p1; do
	n=$(low_sockets $dev)
	[ "$n" -ge 1 ] && pass "$dev: the receive socket is on the low-latency ring ($n socket)" \
		|| fail "$dev: no socket with ver:1 cpy_thresh:1 (ss: $(ss -0 -H -e -i -p 2>/dev/null | grep -A1 ":$dev" | tr '\n' ' ' | cut -c1-200))"
done

section "2. a round trip is well under a millisecond"
ab=$(rtt $T-a 10.1.0.2); info "hostA -> hostB, configured ports: avg ${ab:-none} ms"
under "$ab" 1.0 && pass "configured port to configured port: ${ab} ms (the block ring measures 3 to 4)" || fail "hostA -> hostB round trip ${ab:-failed} ms, want under 1"
ap=$(rtt $T-a 10.200.1.2); info "hostA -> pod1, hot-plugged port: avg ${ap:-none} ms"
under "$ap" 1.0 && pass "configured port to hot-plugged port: ${ap} ms" || fail "hostA -> pod1 round trip ${ap:-failed} ms, want under 1"

section "3. bulk TCP arrives whole"
cat >"$RUNDIR/bulk.py" <<'PYEOF'
import hashlib, random, socket, sys, time
role, host, port, size = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
block = random.Random(484).getrandbits(8 * (1 << 20)).to_bytes(1 << 20, "little")
if role == "want":
    h = hashlib.sha256()
    for _ in range(size >> 20): h.update(block)
    print(h.hexdigest())
elif role == "recv":
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(1); s.settimeout(30)
    c, _ = s.accept(); c.settimeout(30)
    h = hashlib.sha256(); got = 0; t0 = time.time()
    while True:
        b = c.recv(1 << 20)
        if not b: break
        h.update(b); got += len(b)
    print(f"{got} {h.hexdigest()} {int(got * 8 / (time.time() - t0) / 1e6)}")
else:
    c = socket.create_connection((host, port), timeout=10)
    for _ in range(size >> 20): c.sendall(block)
    c.close()
PYEOF
SIZE=$((64 * 1024 * 1024))
WANT=$(python3 "$RUNDIR/bulk.py" want - 0 $SIZE)
# bulk <desc> <from ns> <to ns> <to ip>
bulk() {
	innns "$3" python3 "$RUNDIR/bulk.py" recv "$4" 7484 $SIZE >"$RUNDIR/bulk.out" 2>&1 &
	local rp=$!
	sleep 0.5
	innns "$2" python3 "$RUNDIR/bulk.py" send "$4" 7484 $SIZE 2>"$RUNDIR/bulk.err" || true
	wait $rp
	read -r got sha mbit <"$RUNDIR/bulk.out"
	info "$1: ${got:-0} bytes at ${mbit:-0} Mbit/s"
	[ "${got:-0}" = "$SIZE" ] && [ "${sha:-}" = "$WANT" ] && pass "$1: 64 MB arrived whole (sha256 matches)" \
		|| fail "$1: got ${got:-0} of $SIZE bytes, sha ${sha:-none} want $WANT ($(head -c 200 "$RUNDIR/bulk.err"))"
}
bulk "hostA -> hostB" $T-a $T-b 10.1.0.2
bulk "pod1 -> hostA" $T-p1 $T-a 10.0.0.2
bulk "hostB -> pod1" $T-b $T-p1 10.200.1.2
SEGS_NOTE="pod1 sent with segmentation offload on: $(innns $T-p1 ethtool -k eth0 2>/dev/null | awk '/^tcp-segmentation-offload:/ { print $2 }')"
info "$SEGS_NOTE"

section "4. under load the busy port is held and a quiet one is not delayed"
innns $T-b iperf3 -s -p 5484 -1 -J >"$RUNDIR/udp-server.json" 2>&1 &
IPS=$!
sleep 0.5
# 1.5 Gbit/s of 1400-byte datagrams is about 134 packets a millisecond: over
# the hold's rate of 100, and well inside what one worker forwards on veths.
innns $T-a iperf3 -c 10.1.0.2 -p 5484 -u -b 1500M -l 1400 -t 6 -J >"$RUNDIR/udp-client.json" 2>&1 &
IPC=$!
sleep 1.5
# pod1 -> hostB shares hostB's port with nothing but the stream's delivery
# side; both of the ping's receive ports are quiet.
pb=$(rtt $T-p1 10.1.0.2 400)
wait $IPC; wait $IPS 2>/dev/null
read -r lost pct mbit < <(python3 - "$RUNDIR/udp-server.json" <<'PYEOF'
import json, sys
try:
    doc = json.load(open(sys.argv[1])); end = doc["end"]
    # iperf3 3.16's server puts the rate in sum_received and a zero in sum;
    # older ones have only sum, and 3.9 (Ubuntu 22.04, RHEL 9) leaves its rate
    # at zero too: there the rate is what the intervals add up to.
    e = end.get("sum_received") or end["sum"]
    if not e.get("bits_per_second"): e = end["sum"]
    bps = e.get("bits_per_second") or 0
    if not bps:
        iv = [i["sum"] for i in doc.get("intervals", [])]
        secs = sum(i["seconds"] for i in iv)
        bps = sum(i["bytes"] for i in iv) * 8 / secs if secs else 0
    print(e["lost_packets"], round(e["lost_percent"], 2), int(bps / 1e6))
except Exception as ex:
    print("x x x")
PYEOF
)
info "UDP stream hostA -> hostB: ${mbit} Mbit/s received, ${lost} lost (${pct}%); pod1 -> hostB round trip meanwhile ${pb:-none} ms"
[ "$mbit" != x ] && [ "$mbit" -ge 1200 ] && pass "the stream is delivered (${mbit} of 1500 Mbit/s, ${pct}% lost)" \
	|| fail "UDP stream: ${mbit} Mbit/s received of 1500 offered (${pct}% lost)"
under "$pb" 1.0 && pass "a quiet port's round trip stays under a millisecond beside the stream (${pb} ms)" \
	|| fail "pod1 -> hostB round trip ${pb:-failed} ms while hostA floods; the hold must only ever delay the busy port"

section "5. a port restart keeps the mode"
nsadd $T-c; vlink ${T}c $T-c eth0; innns $T-c ip addr add 10.2.0.2/24 dev eth0; innns $T-c ip route add default via 10.2.0.1
rc "$SOCK" set interfaces ${T}c driver afpacket >/dev/null 2>&1
rc "$SOCK" set interfaces ${T}c address 10.2.0.1/24 >/dev/null 2>&1
rc "$SOCK" commit >/dev/null 2>&1 && pass "commit with a new configured interface applied (port restart)" || fail "commit failed"
ip link set ${T}c arp off 2>/dev/null
up() { innns $T-c ping -c1 -W1 10.200.1.2 >/dev/null 2>&1; }
wait_for 15 up
for dev in ${T}a ${T}b ${T}c ${T}p1; do
	n=$(low_sockets $dev)
	[ "$n" -ge 1 ] && pass "$dev: still on the low-latency ring after the restart" || fail "$dev: not on the low-latency ring after the restart"
done
cp=$(rtt $T-c 10.200.1.2); info "hostC (new port) -> pod1 (replayed port): avg ${cp:-none} ms"
under "$cp" 1.0 && pass "new configured port to replayed hot-plugged port: ${cp} ms" || fail "hostC -> pod1 round trip ${cp:-failed} ms after the restart, want under 1"

section "what the ports counted"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
# The same check as the log line at the end, read while the daemon runs: this
# is where an operator would see it, in the API, the CLI and the metrics.
api "$SOCK" http://teraplane/v1/state/interfaces >"$RUNDIR/ifs.json"
if grep -q '"rxPackets"' "$RUNDIR/ifs.json" && ! grep -q 'rxRingMismatch' "$RUNDIR/ifs.json"; then
	pass "the API reports no ring mismatch on any interface"
else
	fail "the API shows a ring mismatch (or no interfaces): $(grep -o '"rxRingMismatch":[0-9]*' "$RUNDIR/ifs.json" | head -3 | tr '\n' ' ')"
fi
if rc "$SOCK" show interfaces 2>/dev/null | grep -q 'rx-ring-mismatch'; then fail "show interfaces prints rx-ring-mismatch"; else pass "show interfaces prints no rx-ring-mismatch line"; fi
kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
# The port restart in section 5 closed the first runner, which logged each
# port once then; the lines for sections 1 to 4 are the FIRST per interface.
holds() { grep 'pktio receive mix' "$LASTLOG" | grep "interface=$1 " | head -1 | grep -oE 'rx_holds=[0-9]+' | cut -d= -f2; }
ha=$(holds ${T}a); hp=$(holds ${T}p1)
info "receive holds before the restart: ${T}a ${ha:-none}, ${T}p1 ${hp:-none}"
[ "${ha:-0}" -gt 0 ] && pass "the port that carried the stream was held under load ($ha sweeps)" \
	|| fail "the busy port was never held (rx_holds=${ha:-missing}): the stream was forwarded packet by packet"
# Section 3's transfer from pod1 is the only source of super-frames here. If
# none were counted the oversize path was never taken and the sha proves less.
segs=$(grep 'pktio receive mix' "$LASTLOG" | grep "interface=${T}p1 " | head -1 | grep -oE 'segmented_packets=[0-9]+' | cut -d= -f2)
[ "${segs:-0}" -gt 0 ] && pass "the hot-plugged port received $segs super-frames, each larger than a ring slot" \
	|| fail "no super-frame was received from pod1 (segmented_packets=${segs:-missing}): the oversize path was not exercised"
# A super-frame does not fit a ring slot: the kernel leaves it on the socket
# queue (PACKET_COPY_THRESH) and the port fetches it from there. That the two
# stay in step is the one thing the mode asks of a kernel that few programs
# ask, so this is the check that matters on a kernel the mode has not run on.
copies=$(grep 'pktio receive mix' "$LASTLOG" | grep "interface=${T}p1 " | head -1 | grep -oE 'socket_copies=[0-9]+' | cut -d= -f2)
[ "${copies:-0}" -gt 0 ] && pass "$copies of them came through the socket queue" \
	|| fail "no packet was fetched from the socket queue (socket_copies=${copies:-missing})"
if grep -q 'did not match their ring slot' "$LASTLOG"; then
	fail "the ring and the socket queue fell out of step: $(grep 'did not match their ring slot' "$LASTLOG" | head -1 | grep -oE 'interface=.*' | cut -c1-120)"
else
	pass "the ring and the socket queue stayed in step (no copy_mismatch on $(uname -r))"
fi

section "6. TERAPLANE_AFPACKET_LOW_LATENCY=0 is the way back"
# The same daemon and (after section 5's commit) the same three configured
# interfaces, with only the knob changed.
SOCK0="$RUNDIR/$T-off.sock"
export TERAPLANE_AFPACKET_LOW_LATENCY=0
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK0" || { fail "teraplane start with the knob at 0"; finish; exit 1; }
unset TERAPLANE_AFPACKET_LOW_LATENCY
grep -q 'afpacket block receive ring' "$LASTLOG" \
	&& pass "the startup log reports the block ring" || fail "no block-ring line in the startup log"
if grep -q 'afpacket low-latency receive' "$LASTLOG"; then fail "the startup log still reports the low-latency ring"; else pass "the startup log does not report the low-latency ring"; fi
for dev in ${T}a ${T}b; do
	lo=$(low_sockets $dev); bl=$(block_sockets $dev)
	[ "$lo" -eq 0 ] && [ "$bl" -ge 1 ] && pass "$dev: the receive socket is on the block ring ($bl socket)" \
		|| fail "$dev: $lo sockets on the low-latency ring and $bl on the block ring, want 0 and at least 1"
done
ab0=$(rtt $T-a 10.1.0.2); info "hostA -> hostB on the block ring: avg ${ab0:-none} ms"
# Milliseconds are the block ring's signature (1.7 to 4 here, against 0.02),
# and the reason the default changed: if this were fast, the knob would have
# changed the log and nothing else.
[ -n "$ab0" ] && ! under "$ab0" 0.5 && pass "the round trip has the block ring's milliseconds back (${ab0} ms against ${ab} ms)" \
	|| fail "hostA -> hostB round trip ${ab0:-failed} ms with the knob at 0, want over 0.5"

finish
