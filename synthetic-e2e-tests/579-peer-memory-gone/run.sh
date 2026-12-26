#!/usr/bin/env bash
# 579 - A memif or vhost-user peer takes its shared memory away while traffic
# runs in it. The router loses that peer and nothing else.
#
#   [client c 10.0.1.2] -- e579c (afpacket) 10.0.1.1/24
#        Teraplane         e579s (afpacket) 10.0.2.1/24 -- [server s 10.0.2.2]
#                          m0  (memif master) 10.2.0.1/24 -- [peer 10.2.0.2]
#                          vm0 (vhostuser)    10.3.0.1/24 -- [peer 10.3.0.2]
#                          dv0 (dpdk vdev over e579v) 10.0.4.1/24 -- [s 10.0.4.2]
#                                          only in a binary with the dpdk driver
#
# The memory a peer shares is a file the peer owns. When it makes the file
# smaller, an access to a page that is gone raises SIGBUS in whoever makes it.
# For m0 and then for vm0, with a ping every 20 ms between c and s the whole
# time: a peer connects, is pinged and sends UDP to s; it makes its file empty
# with frames in the rings, and holds the connection open.
#   - the daemon is the same process, with no panic;
#   - c and s lose nothing;
#   - the link goes down, once, with one line in the log;
#   - the interface's peer memory faults read 1, in the API, in show interfaces
#     and in the metrics, and the other interface's do not change;
#   - a new peer connects, answers ping, and its UDP arrives at s.
# With the dpdk driver the same is shown in a process that has EAL running.
source "$(dirname "$0")/../lib/common.sh"
T=e579
SOCK="$RUNDIR/$T.sock"
MAC_M=02:57:90:00:00:01 MAC_V=02:57:90:00:00:03

if [ "${E2E_PREBUILT:-}" != 1 ] || [ ! -x "$BIN/e2e-shm-peer" ]; then
	(cd "$REPO" && go build -o "$BIN/e2e-shm-peer" ./synthetic-e2e-tests/579-peer-memory-gone/peer) ||
		{ echo "FATAL: build of the peer failed"; exit 2; }
fi

section "Topology"
nsadd $T-c; nsadd $T-s
vlink ${T}c $T-c eth0; vlink ${T}s $T-s eth0
innns $T-c ip addr add 10.0.1.2/24 dev eth0
innns $T-c ip route add default via 10.0.1.1
innns $T-s ip addr add 10.0.2.2/24 dev eth0
innns $T-s ip route add default via 10.0.2.1
innns $T-s tc qdisc add dev eth0 ingress
innns $T-s tc filter add dev eth0 ingress protocol ip u32 match ip protocol 17 0xff action ok
DPDK=0 SYS="" DV=""
if "$TERAPLANE" -drivers 2>/dev/null | grep -qx dpdk; then
	DPDK=1 SYS="dpdk { hugepages off; memory 256; }"
	vlink ${T}v $T-s eth1
	innns $T-s ip addr add 10.0.4.2/24 dev eth1
	DV="dv0 { driver dpdk; dpdk { device \"net_af_packet0,iface=${T}v\"; } address 10.0.4.1/24; }"
fi
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; metrics { listen 127.0.0.1; port 19579; } $SYS }
interfaces {
    ${T}c { driver afpacket; address 10.0.1.1/24; }
    ${T}s { driver afpacket; address 10.0.2.1/24; }
    m0    { driver memif; memif { socket $RUNDIR/m0.sock; id 0; role master; mode ethernet; } mac $MAC_M; address 10.2.0.1/24; }
    vm0   { driver vhostuser; vhost-user { socket $RUNDIR/vm0.sock; } mac $MAC_V; address 10.3.0.1/24; }
    $DV
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
DAEMON=$LASTPID
rc "$SOCK" events >"$RUNDIR/events.log" 2>&1 &
_PIDS+=("$!")
if [ $DPDK = 1 ]; then
	grep -q 'dpdk via packetio.*interface=dv0' "$LASTLOG" && pass "EAL is up: dv0 is a net_af_packet vdev" || fail "dv0 did not open"
else
	info "no dpdk driver in this binary: the dv0 checks are left out (E2E_TAGS=dpdk runs them)"
fi

# events_are <if> <driver> <ups> <downs>: the link events so far, counted
events_are() { [ "$(grep -cF "$1 ($2): up" "$RUNDIR/events.log")" = "$3" ] && [ "$(grep -cF "$1 ($2): down" "$RUNDIR/events.log")" = "$4" ]; }
# faults_are <if> <n>: the count in the API
faults_are() { [ "$(api "$SOCK" "http://x/v1/state/interfaces/$1" | python3 -c "import sys,json; print(json.load(sys.stdin)['result'].get('peerMemoryFaults', 0))" 2>/dev/null)" = "$2" ]; }
same_process() { kill -0 "$DAEMON" 2>/dev/null; }
udp_at_s() { innns $T-s tc -s filter show dev eth0 ingress | awk '/Sent/ { print $4; exit }' | grep . || echo 0; }
udp_grows() { local a; a=$(udp_at_s); sleep 0.2; [ "$(udp_at_s)" -gt $((a + 50)) ]; }
# peer <driver> <socket> <address> <mac>: in the background, PEER is its pid
peer() {
	: >"$RUNDIR/peer.log"
	"$BIN/e2e-shm-peer" -driver "$1" -socket "$2" -addr "$3" -gw-mac "$4" -dst 10.0.2.2 >"$RUNDIR/peer.log" 2>&1 &
	PEER=$!
	_PIDS+=("$PEER")
}
said() { grep -q "$1" "$RUNDIR/peer.log"; }

# gone <if> <driver> <address> <mac> <the other interface> <its faults, before and after>
gone() {
	local n=$1 drv=$2 ip=$3 mac=$4 other=$5 first line gaps
	section "$n ($drv): a peer with traffic in both directions"
	ip netns exec $T-c ping -i 0.02 10.0.2.2 >"$RUNDIR/ping.$n" 2>&1 &
	local ping=$!
	_PIDS+=("$ping")
	peer $drv "$RUNDIR/$n.sock" $ip $mac; first=$PEER
	expect_eventually "teractl events: $n ($drv): up" 5 events_are $n $drv 1 0
	expect_eventually "c pings the peer" 5 innns $T-c ping -c1 -W1 $ip
	expect_eventually "the peer's UDP arrives at s" 5 udp_grows

	section "$n ($drv): the peer makes its memory file empty"
	kill -USR1 "$PEER"
	expect_eventually "the peer did" 3 said truncated
	expect_eventually "teractl events: $n ($drv): down" 5 events_are $n $drv 1 1
	same_process && pass "the daemon is still the same process" || fail "the daemon is gone: $(tail -1 "$LASTLOG" | cut -c1-160)"
	kill -0 "$first" 2>/dev/null && pass "the peer still holds its end open: the router dropped the connection" || fail "the peer exited"
	expect_eventually "the API: $n peerMemoryFaults 1" 3 faults_are $n 1
	line=$(rc "$SOCK" show interfaces 2>/dev/null | grep -E "^ +$n +peer-memory 1 connection:")
	[ -n "$line" ] && pass "show interfaces: $(echo $line)" || fail "show interfaces does not say peer-memory 1 for $n"
	curl -s --max-time 2 http://127.0.0.1:19579/metrics | grep -q "^teraplane_interface_peer_memory_faults_total{.*\"$n\".*} 1$" &&
		pass "metrics: teraplane_interface_peer_memory_faults_total is 1 for $n" || fail "the metric is not 1 for $n"
	line=$(grep -c "shared memory became inaccessible.*interface=$n" "$LASTLOG")
	[ "$line" = 1 ] && pass "the log says it once, with the interface" || fail "$line log lines for $n, want 1"
	sleep 1
	faults_are $n 1 && events_are $n $drv 1 1 && pass "a second later: still one fault and one link down" || fail "the fault or the link event repeated"

	section "$n ($drv): a new peer"
	peer $drv "$RUNDIR/$n.sock" $ip $mac
	expect_eventually "teractl events: $n ($drv): up again" 5 events_are $n $drv 2 1
	expect_eventually "c pings the new peer" 5 innns $T-c ping -c1 -W1 $ip
	expect_eventually "the new peer's UDP arrives at s" 5 udp_grows
	kill -INT "$ping" 2>/dev/null; wait "$ping"
	line=$(grep "packets transmitted" "$RUNDIR/ping.$n")
	# The one in flight when ping is stopped counts as lost in its summary: what
	# must not be there is a gap in the answers.
	gaps=$(sed -n 's/.*icmp_seq=\([0-9]*\) .*time=.*/\1/p' "$RUNDIR/ping.$n" | awk 'NR == 1 { p = $1 - 1 } { if ($1 != p + 1) print p + 1 "-" $1 - 1; p = $1 }')
	if [ -z "$gaps" ] && awk '{ exit !($1 > 100 && $4 >= $1 - 1) }' <<<"$line"; then
		pass "c to s all the while, no gap: $line"
	else
		fail "c to s: missing ${gaps:-the end} of: $line"
	fi
	[ $DPDK = 1 ] && expect_ping "s answers through dv0" $T-c 10.0.4.2
	kill "$PEER" "$first" 2>/dev/null
	wait "$PEER" "$first" 2>/dev/null
	expect_eventually "the new peer leaves: down, as any other" 5 events_are $n $drv 2 2
	faults_are $n 1 && pass "a peer that leaves is not a fault: still 1" || fail "$n's faults changed when a peer left"
	faults_are "$other" "$6" && pass "$other's count is $6" || fail "$other's count is not $6"
}
innns $T-c ping -c2 -W1 10.0.2.2 >/dev/null 2>&1 # resolve c and s first: the loss counted is not ARP's
gone m0 memif 10.2.0.2 $MAC_M vm0 0
same_process && gone vm0 vhostuser 10.3.0.2 $MAC_V m0 1

section "sanity"
same_process && pass "the daemon ran to the end" || fail "the daemon is gone"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
