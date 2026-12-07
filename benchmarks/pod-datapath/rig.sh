#!/usr/bin/env bash
# Single-box pod-to-pod east-west rig for the K8s-datapath investigation
# (experiment E2, docs/RESULTS-K8S-DATAPATH). One committed script: it builds
# the topology, runs the userspace forwarder between two "pods", drives it with
# the built-in traffic generator + sink, and (optionally) captures a full-path
# perf profile that scripts/classify-cycles.py buckets into
# kernel / boundary / copy / userspace.
#
#   pod-a (netns)                teraplane (host, 1 core)              pod-b (netns)
#    eth0 10.244.0.2/24 -- vpa -- vpa 10.244.0.1  vpb 10.244.1.1 -- vpb -- eth0 10.244.1.2/24
#    traffic gen  ------------------ forwards vpa -> vpb ----------------> traffic sink
#
# This is the pod-local topology (veth, no NIC/DMA/RSS): do NOT conflate with
# the 10G/100G wire benchmarks. The attachment is plain AF_PACKET
# (recvmmsg/sendmmsg, one copy/pkt) which is what the CNI ships today.
#
# Usage:
#   sudo ./rig.sh                 # 64B, unlimited, 20s, perf capture on
#   sudo SIZE=1500 ./rig.sh       # bulk-throughput frame size
#   sudo PPS=1m PERF=0 ./rig.sh   # fixed offered load, no profile (pps only)
#
# Env: SIZE(64) PPS(0=unlimited) DUR(20) CAPTURE(10) PERF(1)
#      GEN_CORE(1) FWD_CORE(3) SINK_CORE(5)
set -u

SIZE=${SIZE:-64}
PPS=${PPS:-0}
DUR=${DUR:-20}
CAPTURE=${CAPTURE:-10}
PERF=${PERF:-1}
GEN_CORE=${GEN_CORE:-1}
FWD_CORE=${FWD_CORE:-3}
SINK_CORE=${SINK_CORE:-5}

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$REPO/bin"
TERAPLANE="$BIN/teraplane"
RCTL="$BIN/teractl"
OUT="$(dirname "$0")/out"
mkdir -p "$OUT"
RUNDIR="$(mktemp -d /tmp/pod-rig.XXXXXX)"
FLAME="${FLAME:-/tmp/FlameGraph}"

[ "$(id -u)" = 0 ] || { echo "run as root (netns + perf)"; exit 1; }

echo "== building =="
( cd "$REPO" && go build -o "$TERAPLANE" ./cmd/teraplane && go build -o "$RCTL" ./cmd/teractl ) || exit 1

TERAPLANE_PID=""
cleanup() {
	[ -n "$TERAPLANE_PID" ] && kill "$TERAPLANE_PID" 2>/dev/null
	ip netns del pod-a 2>/dev/null
	ip netns del pod-b 2>/dev/null
	ip link del vpa 2>/dev/null
	ip link del vpb 2>/dev/null
	rm -rf "$RUNDIR"
}
trap cleanup EXIT INT TERM

echo "== topology =="
ip netns del pod-a 2>/dev/null; ip netns del pod-b 2>/dev/null
ip link del vpa 2>/dev/null; ip link del vpb 2>/dev/null
ip netns add pod-a
ip netns add pod-b
ip link add vpa type veth peer name eth0 netns pod-a
ip link add vpb type veth peer name eth0 netns pod-b

# host-side veth ends: teraplane owns the L3 addresses internally, so the kernel
# ends carry no IP. Offloads off so frames are plain (afpacket sees real bytes,
# not GSO super-frames) - matches the CNI's pod-veth setup.
for h in vpa vpb; do
	ip link set "$h" up
	ethtool -K "$h" tx off rx off gso off gro off tso off >/dev/null 2>&1
	# no kernel routing/arp noise on the tap ends
	sysctl -qw "net.ipv6.conf.$h.disable_ipv6=1" 2>/dev/null
done

setup_pod() { # ns ip gw core
	local ns=$1 ip=$2 gw=$3
	innns() { ip netns exec "$ns" "$@"; }
	innns ip link set lo up
	innns ip link set eth0 up
	innns ip addr add "$ip/24" dev eth0
	innns ip route add default via "$gw"
	innns ethtool -K eth0 tx off rx off gso off gro off tso off >/dev/null 2>&1
	unset -f innns
}
setup_pod pod-a 10.244.0.2 10.244.0.1
setup_pod pod-b 10.244.1.2 10.244.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname podrig; }
interfaces {
    vpa { driver afpacket; address 10.244.0.1/24; }
    vpb { driver afpacket; address 10.244.1.1/24; }
}
routing { table main { } }
EOF

echo "== start forwarder (pinned to core $FWD_CORE) =="
taskset -c "$FWD_CORE" "$TERAPLANE" -config "$RUNDIR/teraplane.conf" -socket "$RUNDIR/g.sock" \
	-state-dir "$RUNDIR/state" -log-level info >"$OUT/teraplane.log" 2>&1 &
TERAPLANE_PID=$!
for i in $(seq 1 50); do [ -S "$RUNDIR/g.sock" ] && break; sleep 0.1; done
[ -S "$RUNDIR/g.sock" ] || { echo "teraplane did not come up"; cat "$OUT/teraplane.log"; exit 1; }

# teraplane learns the ingress MAC pods send to (its own vpa/vpb kernel MAC).
GWMAC=$(cat /sys/class/net/vpa/address)
echo "   teraplane vpa ingress MAC = $GWMAC  (pod-a sends here)"

# Warm the forwarder's ARP for pod-b (10.244.1.2) so steady state has no glean.
ip netns exec pod-b ping -c1 -W1 10.244.1.1 >/dev/null 2>&1
timeout 2 ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$SIZE" -pps 50k \
	-dst-ip 10.244.1.2 -src-ip 10.244.0.2 -dst-mac "$GWMAC" -duration 1s >/dev/null 2>&1
sleep 0.5

echo "== drive: gen(core $GEN_CORE) -> teraplane -> sink(core $SINK_CORE)  size=$SIZE pps=$PPS dur=${DUR}s =="
taskset -c "$SINK_CORE" ip netns exec pod-b "$RCTL" traffic sink eth0 \
	-duration "${DUR}s" >"$OUT/sink.txt" 2>&1 &
SINK_PID=$!
sleep 0.3
taskset -c "$GEN_CORE" ip netns exec pod-a "$RCTL" traffic gen eth0 \
	-size "$SIZE" -pps "$PPS" -dst-ip 10.244.1.2 -src-ip 10.244.0.2 \
	-dst-mac "$GWMAC" -flows 1024 -duration "${DUR}s" >"$OUT/gen.txt" 2>&1 &
GEN_PID=$!

if [ "$PERF" = 1 ]; then
	sleep 3 # let it reach steady state before sampling
	echo "== perf record -a -F 997 -g for ${CAPTURE}s (full path, all cores) =="
	perf record -a -F 997 -g -o "$RUNDIR/perf.data" -- sleep "$CAPTURE" 2>/dev/null
fi

wait "$GEN_PID" 2>/dev/null
kill "$SINK_PID" 2>/dev/null; wait "$SINK_PID" 2>/dev/null

echo ""
echo "== throughput =="
echo "-- generator --"; tail -3 "$OUT/gen.txt"
echo "-- sink (forwarded pps received at pod-b) --"; tail -3 "$OUT/sink.txt"
"$RCTL" -socket "$RUNDIR/g.sock" show interfaces 2>/dev/null | grep -iE "vpa|vpb|rx|tx" | head || true

if [ "$PERF" = 1 ] && [ -f "$RUNDIR/perf.data" ]; then
	echo ""
	echo "== per-stage cycle attribution (scripts/classify-cycles.py) =="
	perf script -i "$RUNDIR/perf.data" 2>/dev/null > "$RUNDIR/perf.script"
	SC="$FLAME/stackcollapse-perf.pl"

	echo ""
	echo "### WHOLE SYSTEM (gen + forward + sink: the full pod-to-pod path)"
	"$SC" "$RUNDIR/perf.script" 2>/dev/null | python3 "$REPO/scripts/classify-cycles.py"

	echo ""
	echo "### FORWARDER CORE $FWD_CORE ONLY (teraplane worker: userspace graph + its syscalls/copy)"
	perf script -i "$RUNDIR/perf.data" --cpu="$FWD_CORE" 2>/dev/null \
		| "$SC" 2>/dev/null | python3 "$REPO/scripts/classify-cycles.py"

	cp "$RUNDIR/perf.data" "$OUT/perf.data" 2>/dev/null
	echo ""
	echo "perf.data saved to $OUT/perf.data  (flamegraph: $SC ... | $FLAME/flamegraph.pl)"
fi
echo ""
echo "done."
