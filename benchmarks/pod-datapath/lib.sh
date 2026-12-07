# Shared topology + forwarder plumbing for the pod-datapath rig (E2/E3/E4).
# Sourced by validate.sh, rig.sh, compare.sh. Not executable on its own.
#
#   pod-a (netns)                forwarder (host)                 pod-b (netns)
#    eth0 10.244.0.2/24 -- vpa -- vpa/.0.1     vpb/.1.1 -- vpb -- eth0 10.244.1.2/24
#
# The forwarder is either teraplane (afpacket|afpacketmmap|afxdp) or the TCX eBPF
# program (bin/ebpffwd). Pods reach it via static neighbors so no ARP responder
# is required for the eBPF arm.

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIN="$REPO/bin"
TERAPLANE="$BIN/teraplane"
RCTL="$BIN/teractl"
EBPFFWD="$BIN/ebpffwd"
EBPF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ebpf"
OUTDIR="${OUTDIR:-$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/out}"
FLAME="${FLAME:-/tmp/FlameGraph}"

A_IP=10.244.0.2; A_GW=10.244.0.1
B_IP=10.244.1.2; B_GW=10.244.1.1

mac_of()      { cat "/sys/class/net/$1/address"; }
mac_of_ns()   { ip netns exec "$1" cat /sys/class/net/eth0/address; }
txpkts()      { cat "/sys/class/net/$1/statistics/tx_packets"; }

build_all() {
	( cd "$REPO" && go build -o "$TERAPLANE" ./cmd/teraplane && go build -o "$RCTL" ./cmd/teractl \
		&& go build -o "$EBPFFWD" ./cmd/ebpffwd ) || return 1
	( cd "$EBPF_DIR" && ./build.sh ) || return 1
	mkdir -p "$OUTDIR"
}

topo_up() {
	topo_down
	ip netns add pod-a
	ip netns add pod-b
	ip link add vpa type veth peer name eth0 netns pod-a
	ip link add vpb type veth peer name eth0 netns pod-b
	local h
	for h in vpa vpb; do
		ip link set "$h" up
		ethtool -K "$h" tx off rx off gso off gro off tso off >/dev/null 2>&1
		sysctl -qw "net.ipv6.conf.$h.disable_ipv6=1" 2>/dev/null
	done
	_pod pod-a "$A_IP" "$A_GW"
	_pod pod-b "$B_IP" "$B_GW"
}

# topo_up_bridge: the Flannel same-node model. Both pods on ONE /24, their host
# veth ends enslaved to a Linux bridge (like cni0); the kernel L2-forwards
# between them, never leaving the kernel and never touching userspace. No
# gateway (same L2 segment). This is the "regular veth, all in kernel" baseline.
topo_up_bridge() {
	topo_down
	ip link del br-pod 2>/dev/null
	ip netns add pod-a
	ip netns add pod-b
	ip link add vpa type veth peer name eth0 netns pod-a
	ip link add vpb type veth peer name eth0 netns pod-b
	ip link add br-pod type bridge
	ip link set br-pod up
	local h
	for h in vpa vpb; do
		ip link set "$h" master br-pod
		ip link set "$h" up
		ethtool -K "$h" tx off rx off gso off gro off tso off >/dev/null 2>&1
		sysctl -qw "net.ipv6.conf.$h.disable_ipv6=1" 2>/dev/null
	done
	# Pure L2 forwarding: keep bridged frames OUT of iptables/conntrack (the
	# kernel-bridge FLOOR). If br_netfilter is loaded, bridge-nf-call-iptables=1
	# would push L2 frames through the L3 FORWARD chain, where a default-DROP
	# policy silently eats them. A real K8s node runs with it ON plus kube-proxy
	# rules, which ADD conntrack/iptables cost on top of this floor.
	sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null
	sysctl -qw net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null
	sysctl -qw net.bridge.bridge-nf-call-arptables=0 2>/dev/null
	_pod_l2 pod-a 10.244.0.2
	_pod_l2 pod-b 10.244.0.3
	# warm ARP + the bridge fdb both directions so steady state is fdb-hit, not flood
	ip netns exec pod-a ping -c2 -W1 10.244.0.3 >/dev/null 2>&1
	ip netns exec pod-b ping -c2 -W1 10.244.0.2 >/dev/null 2>&1
}

_pod_l2() { # ns ip  (same-subnet, no gateway)
	local ns=$1 ip=$2
	ip netns exec "$ns" ip link set lo up
	ip netns exec "$ns" ip link set eth0 up
	ip netns exec "$ns" ip addr add "$ip/24" dev eth0
	ip netns exec "$ns" ethtool -K eth0 tx off rx off gso off gro off tso off >/dev/null 2>&1
}

_pod() { # ns ip gw
	local ns=$1 ip=$2 gw=$3
	ip netns exec "$ns" ip link set lo up
	ip netns exec "$ns" ip link set eth0 up
	ip netns exec "$ns" ip addr add "$ip/24" dev eth0
	ip netns exec "$ns" ip route add default via "$gw"
	ip netns exec "$ns" ethtool -K eth0 tx off rx off gso off gro off tso off >/dev/null 2>&1
}

# static neighbors: pods send frames straight to the host-side veth MACs (no ARP
# responder needed). Required for the eBPF arm; harmless for teraplane.
static_neighbors() {
	ip netns exec pod-a ip neigh replace "$A_GW" lladdr "$(mac_of vpa)" nud permanent dev eth0
	ip netns exec pod-b ip neigh replace "$B_GW" lladdr "$(mac_of vpb)" nud permanent dev eth0
}

topo_down() {
	[ -n "${TERAPLANE_PID:-}" ] && kill "$TERAPLANE_PID" 2>/dev/null
	[ -n "${FWD_PID:-}" ] && kill "$FWD_PID" 2>/dev/null
	ip netns del pod-a 2>/dev/null
	ip netns del pod-b 2>/dev/null
	ip link del vpa 2>/dev/null
	ip link del vpb 2>/dev/null
	ip link del br-pod 2>/dev/null
}

# start_teraplane_fwd <driver> [core] : afpacket | afpacketmmap | afxdp
start_teraplane_fwd() {
	local drv=$1 core=${2:-3} extra=""
	[ "$drv" = afxdp ] && extra="generic;"
	local conf="$OUTDIR/teraplane.conf"
	cat >"$conf" <<EOF
system { hostname podrig; }
interfaces {
    vpa { driver $drv; $extra address 10.244.0.1/24; }
    vpb { driver $drv; $extra address 10.244.1.1/24; }
}
routing { table main { } }
EOF
	taskset -c "$core" "$TERAPLANE" -config "$conf" -socket "$OUTDIR/g.sock" \
		-state-dir "$OUTDIR/state" -log-level info >"$OUTDIR/teraplane.log" 2>&1 &
	TERAPLANE_PID=$!
	local i
	for i in $(seq 1 60); do [ -S "$OUTDIR/g.sock" ] && return 0; sleep 0.1; done
	echo "teraplane ($drv) did not come up"; cat "$OUTDIR/teraplane.log"; return 1
}

# start_ebpf_fwd <peer|plain> <change_type 0|1>
start_ebpf_fwd() {
	local mode=$1 ct=${2:-0} peerflag="" ctflag=""
	[ "$mode" = peer ] && peerflag="-peer"
	[ "$ct" = 1 ] && ctflag="-change-type"
	static_neighbors
	"$EBPFFWD" -obj "$EBPF_DIR/forward.bpf.o" $peerflag $ctflag -stats 0 \
		-route "vpa,vpb,$(mac_of_ns pod-b),$(mac_of vpb)" \
		-route "vpb,vpa,$(mac_of_ns pod-a),$(mac_of vpa)" \
		>"$OUTDIR/ebpf.log" 2>&1 &
	FWD_PID=$!
	local i
	for i in $(seq 1 40); do grep -q "^ready" "$OUTDIR/ebpf.log" 2>/dev/null && return 0; sleep 0.1; done
	echo "ebpffwd did not come up"; cat "$OUTDIR/ebpf.log"; return 1
}

# gen_burst <size> <pps> <seconds> : drive pod-a -> pod-b, gen on GEN_CORE
gen_burst() { # size pps sec [gencore] [sinkcore]
	local size=$1 pps=$2 sec=$3 gc=${4:-1} sc=${5:-5}
	taskset -c "$sc" ip netns exec pod-b "$RCTL" traffic sink eth0 -duration "${sec}s" >"$OUTDIR/sink.txt" 2>&1 &
	local sink=$!
	sleep 0.3
	taskset -c "$gc" ip netns exec pod-a "$RCTL" traffic gen eth0 -size "$size" -pps "$pps" \
		-dst-ip "$B_IP" -src-ip "$A_IP" -dst-mac "$(mac_of vpa)" -flows 1024 -duration "${sec}s" \
		>"$OUTDIR/gen.txt" 2>&1
	kill "$sink" 2>/dev/null; wait "$sink" 2>/dev/null
}
