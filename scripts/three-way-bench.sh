#!/usr/bin/env bash
# three-way-bench.sh — kernel vs afpacket (recvmmsg/sendmmsg) vs afpacketmmap
# (PACKET_RX_RING/PACKET_TX_RING), same topology/pinning/offloads/traffic.
#
# Topology (all offloads off, static gateway MACs):
#   client ns [cveth1 10.1.0.2/16] <-veth-> [cveth0] router ns
#   server ns [sveth1 10.2.0.2/16] <-veth-> [sveth0] router ns
#
# Tests per phase (REPS each):
#   tcp        iperf3 single stream            -> Gbps, retransmits
#   udp64/512/1400  iperf3 -u -b 0             -> delivered Mpps, loss
#   raw64      2x examples/sender flood (fwd-limited) -> delivered Mpps at receiver
# Each run also records busy cores (mpstat) and, for router phases,
# syscalls/s (perf stat raw_syscalls:sys_enter on the router).
#
# Results: CSV on stdout; raw logs under $OUT.
set -e
cd "$(dirname "$0")/.."

DUR=${DUR:-8}
REPS=${REPS:-3}
BIN=${BIN:-/tmp/teraplane-bin}
OUT=${OUT:-/tmp/teraplane-threeway}
CPU_ROUTER=${CPU_ROUTER:-4}
CPU_CLIENT=${CPU_CLIENT:-2}
CPU_CLIENT2=${CPU_CLIENT2:-3}

mkdir -p "$BIN" "$OUT"
go build -o "$BIN/" ./examples/router ./examples/sender ./examples/receiver

CL="ip netns exec tera-client"
SV="ip netns exec tera-server"
RT="ip netns exec tera-router"

cleanup() {
    pkill -f "$BIN/router" 2>/dev/null || true
    pkill -f "$BIN/sender" 2>/dev/null || true
    # NB: vpp's comm is vpp_main; match the config path (excluding our own
    # shell, whose cmdline doesn't contain it as a word boundary at exec)
    for pid in $(pgrep -f 'vpp -c .*vpp-teraplane-startup.conf' 2>/dev/null); do
        kill -9 "$pid" 2>/dev/null || true
    done
    rm -f /dev/shm/vpp-teraplane-*
    $SV pkill iperf3 2>/dev/null || true
    ip netns del tera-client 2>/dev/null || true
    ip netns del tera-server 2>/dev/null || true
    ip netns del tera-router 2>/dev/null || true
}
trap cleanup EXIT
cleanup 2>/dev/null || true

# ---- topology ----
ip netns add tera-client; ip netns add tera-server; ip netns add tera-router
ip link add cveth1 netns tera-client type veth peer name cveth0 netns tera-router
ip link add sveth1 netns tera-server type veth peer name sveth0 netns tera-router
for ns in tera-client tera-server tera-router; do
    ip netns exec $ns sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    ip netns exec $ns ip link set lo up
done
$CL ip link set cveth1 up; $RT ip link set cveth0 up
$SV ip link set sveth1 up; $RT ip link set sveth0 up
$CL ip addr add 10.1.0.2/16 dev cveth1
$SV ip addr add 10.2.0.2/16 dev sveth1
$CL ip route add 10.2.0.0/16 via 10.1.0.1
$SV ip route add 10.1.0.0/16 via 10.2.0.1
CMAC=$($RT cat /sys/class/net/cveth0/address)
SMAC=$($RT cat /sys/class/net/sveth0/address)
CLMAC=$($CL cat /sys/class/net/cveth1/address)
SVMAC=$($SV cat /sys/class/net/sveth1/address)
$CL ip neigh replace 10.1.0.1 lladdr $CMAC dev cveth1 nud permanent
$SV ip neigh replace 10.2.0.1 lladdr $SMAC dev sveth1 nud permanent
$CL ethtool -K cveth1 tso off gso off gro off tx off >/dev/null 2>&1 || true
$SV ethtool -K sveth1 tso off gso off gro off tx off >/dev/null 2>&1 || true
$RT ethtool -K cveth0 tso off gso off gro off tx off >/dev/null 2>&1 || true
$RT ethtool -K sveth0 tso off gso off gro off tx off >/dev/null 2>&1 || true
$SV iperf3 -s -D
sleep 0.5

RPID=""

VPPCTL="vppctl -s /run/vpp-teraplane/cli.sock"

start_vpp() { # $1 logfile-tag
    mkdir -p /run/vpp-teraplane
    rm -f /dev/shm/vpp-teraplane-* # stale API segments from a killed instance
    $RT vpp -c "$(pwd)/scripts/vpp-teraplane-startup.conf" > "$OUT/vpp-$1.log" 2>&1 &
    RPID=$!
    local i
    for i in $(seq 40); do
        $VPPCTL show version >/dev/null 2>&1 && break
        sleep 0.5
    done
    $VPPCTL show version >/dev/null || { echo "vpp did not start ($OUT/vpp-$1.log)"; exit 1; }
    {
        # cksum-gso-disable: VPP's vnet-hdr offload feature wedges af_packet
        # on veths whose offloads are already disabled (as this topology
        # requires), and disabling it also matches the teraplane backends
        # (real checksums on the wire, no virtio headers).
        $VPPCTL create host-interface name cveth0 cksum-gso-disable
        $VPPCTL create host-interface name sveth0 cksum-gso-disable
        # pin VPP's generated MACs back to the veth originals (applied to
        # the Linux device too) so the static gateway neighbors on the
        # client/server stay identical to the other phases
        $VPPCTL set interface mac address host-cveth0 $CMAC
        $VPPCTL set interface mac address host-sveth0 $SMAC
        $VPPCTL set interface state host-cveth0 up
        $VPPCTL set interface state host-sveth0 up
        $VPPCTL set interface ip address host-cveth0 10.1.0.1/16
        $VPPCTL set interface ip address host-sveth0 10.2.0.1/16
        $VPPCTL ip route add 1.0.0.0/16 via 10.2.0.2 host-sveth0
        # static neighbors, mirroring the teraplane router's static adjacencies
        $VPPCTL set ip neighbor static host-cveth0 10.1.0.2 $CLMAC
        $VPPCTL set ip neighbor static host-sveth0 10.2.0.2 $SVMAC
        # polling is VPP's performance configuration (default for host
        # interfaces is interrupt mode, tuned for idle power, ~2ms latency)
        $VPPCTL set interface rx-mode host-cveth0 polling
        $VPPCTL set interface rx-mode host-sveth0 polling
        $VPPCTL show interface address
        $VPPCTL show hardware-interfaces brief
    } > "$OUT/vpp-$1-config.log" 2>&1
    # warm up ARP on both hops (VPP gleans each side on first use)
    local ok="" i
    for i in $(seq 10); do
        if $CL ping -c 1 -W 1 10.2.0.2 >/dev/null 2>&1; then ok=1; break; fi
    done
    [ -n "$ok" ] || {
        { $VPPCTL show interface; $VPPCTL show errors; $VPPCTL show trace; } >> "$OUT/vpp-$1-config.log" 2>&1
        echo "vpp path broken ($OUT/vpp-$1.log, -config.log)"
        exit 1
    }
    $VPPCTL clear runtime; $VPPCTL clear errors; $VPPCTL clear interfaces
}
stop_vpp() { # $1 logfile-tag: capture VPP's own telemetry, then stop
    {
        echo "=== show runtime ==="; $VPPCTL show runtime
        echo "=== show errors ==="; $VPPCTL show errors
        echo "=== show interface ==="; $VPPCTL show interface
    } > "$OUT/vpp-$1-stats.log" 2>&1
    kill $RPID 2>/dev/null; wait $RPID 2>/dev/null || true; RPID=""
}

start_router() { # $1 io-backend, $2 logfile-tag
    $RT taskset -c $CPU_ROUTER "$BIN/router" -io "$1" \
        -port cveth0,10.1.0.0/16,$CLMAC \
        -port sveth0,10.2.0.0/16,$SVMAC \
        -route 1.0.0.0/16,1 > "$OUT/router-$1-$2.log" 2>&1 &
    RPID=$!
    sleep 0.5
    $CL ping -c 1 -W 2 10.2.0.2 >/dev/null || { echo "$1 path broken ($OUT/router-$1-$2.log)"; exit 1; }
}
stop_router() { kill -INT $RPID 2>/dev/null; wait $RPID 2>/dev/null || true; RPID=""; }

kernel_on() {
    $RT ip addr add 10.1.0.1/16 dev cveth0
    $RT ip addr add 10.2.0.1/16 dev sveth0
    $RT sysctl -qw net.ipv4.ip_forward=1
    $RT sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.cveth0.rp_filter=0 net.ipv4.conf.sveth0.rp_filter=0
    $RT ip route add 1.0.0.0/16 via 10.2.0.2
    $CL ping -c 1 -W 2 10.2.0.2 >/dev/null
}
kernel_off() {
    $RT ip route del 1.0.0.0/16 via 10.2.0.2 2>/dev/null || true
    $RT ip addr del 10.1.0.1/16 dev cveth0
    $RT ip addr del 10.2.0.1/16 dev sveth0
    $RT sysctl -qw net.ipv4.ip_forward=0
}

# measurement wrappers -------------------------------------------------------
busy_from_mpstat() { awk '/Average/ && $2 ~ /^[0-9]+$/ {b += (100-$NF)/100} END {printf "%.2f", b}' "$1"; }

syscount_start() { # router phases only
    if [ -n "$RPID" ]; then
        perf stat -e raw_syscalls:sys_enter -p $RPID -o "$OUT/sysc.tmp" -- sleep $DUR &
        SYSCPID=$!
    else
        SYSCPID=""
    fi
}
syscount_get() { # call only after waiting for $SYSCPID in the main shell
    if [ -n "$SYSCPID" ]; then
        awk '/raw_syscalls/ {gsub(",","",$1); printf "%.0f", $1/'"$DUR"'}' "$OUT/sysc.tmp"
    else
        echo "-"
    fi
}

run_tcp() { # -> gbps retrans
    $CL taskset -c $CPU_CLIENT iperf3 -c 10.2.0.2 -t $DUR -J | python3 -c '
import json,sys
d=json.load(sys.stdin)
print("%.2f %d" % (d["end"]["sum_received"]["bits_per_second"]/1e9, d["end"]["sum_sent"]["retransmits"]))'
}

run_udp() { # $1 payload size -> rx_mpps lost_pct (retries transient iperf3 errors)
    local try out
    for try in 1 2 3; do
        out=$($CL taskset -c $CPU_CLIENT iperf3 -c 10.2.0.2 -u -b 0 -l $1 -t $DUR -J | python3 -c '
import json,sys
d=json.load(sys.stdin)
if "error" in d or "end" not in d or "sum" not in d.get("end",{}):
    print("RETRY")
else:
    s=d["end"]["sum"]
    tx=s["packets"]/s["seconds"]/1e6
    lp=s["lost_percent"]
    print("%.3f %.1f" % (tx*(1-lp/100.0), lp))')
        if [ "$out" != "RETRY" ]; then echo "$out"; return; fi
        sleep 2
    done
    echo "nan nan"
}

run_raw64() { # -> delivered mpps at receiver
    ip netns exec tera-client taskset -c $CPU_CLIENT "$BIN/sender" -iface cveth1 \
        -duration $((DUR+3))s -routes 1 -flows 1024 -dst-mac $CMAC >/dev/null 2>&1 &
    ip netns exec tera-client taskset -c $CPU_CLIENT2 "$BIN/sender" -iface cveth1 \
        -duration $((DUR+3))s -routes 1 -flows 1024 -dst-mac $CMAC >/dev/null 2>&1 &
    sleep 1
    ip netns exec tera-server "$BIN/receiver" -iface sveth1 -duration ${DUR}s 2>/dev/null \
        | awk '/received.*Mpps avg/ {for (i=1;i<=NF;i++) if ($i=="Mpps") print $(i-1)}'
    wait
}

measure() { # $1 phase $2 test $3 rep; runs the test with mpstat+syscalls around it
    mpstat -P ALL $DUR 1 > "$OUT/mpstat.tmp" &
    MPPID=$!
    syscount_start
    local result
    case "$2" in
        tcp)     result=$(run_tcp) ;;
        udp*)    result=$(run_udp "${2#udp}") ;;
        raw64)   result="$(run_raw64) -" ;;
    esac
    wait $MPPID
    if [ -n "$SYSCPID" ]; then wait $SYSCPID 2>/dev/null || true; fi
    local sysc; sysc=$(syscount_get)
    local busy; busy=$(busy_from_mpstat "$OUT/mpstat.tmp")
    echo "$1,$2,$3,$(echo $result | tr ' ' ','),$busy,$sysc"
}

echo "phase,test,rep,metric1,metric2,busy_cores,router_syscalls_per_s"
TESTS="${TESTS:-tcp udp64 udp512 udp1400 raw64}"
PHASES="${PHASES:-kernel afpacket afpacketmmap vpp}"

for phase in $PHASES; do
    case $phase in
    kernel)
        kernel_on
        for t in $TESTS; do for r in $(seq $REPS); do measure kernel $t $r; done; done
        kernel_off
        ;;
    afpacket | afpacketmmap)
        for t in $TESTS; do
            start_router $phase $t
            for r in $(seq $REPS); do measure $phase $t $r; done
            stop_router
        done
        ;;
    vpp)
        command -v vppctl >/dev/null || { echo "vpp,skipped,-,-,-,-,- (vpp not installed)"; continue; }
        for t in $TESTS; do
            start_vpp $t
            for r in $(seq $REPS); do measure vpp $t $r; done
            stop_vpp $t
        done
        ;;
    esac
done
