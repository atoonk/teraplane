#!/usr/bin/env bash
# kernel-vs-teraplane.sh — race the Linux kernel's forwarding plane against the
# teraplane router between two namespaces, with iperf3. Requires root.
#
#   client ns [cveth1 10.1.0.2/16] <--veth--> [cveth0] router ns
#   server ns [sveth1 10.2.0.2/16] <--veth--> [sveth0] router ns
#
# Phase 1: kernel routes in the router ns (offloads on, then off).
# Phase 2: kernel IPs removed; examples/router forwards the same veths via
#          AF_PACKET. Static neighbor entries pin the gateway MACs (the
#          teraplane dataplane has no ARP node yet), and client/server offloads
#          stay off so it sees real <=1514B frames with real checksums.
set -e
cd "$(dirname "$0")/.."

DUR=${DUR:-8}
BIN=${BIN:-/tmp/teraplane-bin}
mkdir -p "$BIN"
go build -o "$BIN/" ./examples/router

CL="ip netns exec tera-client"
SV="ip netns exec tera-server"
RT="ip netns exec tera-router"

cleanup() {
    pkill -f "$BIN/router" 2>/dev/null || true
    $SV pkill iperf3 2>/dev/null || true
    ip netns del tera-client 2>/dev/null || true
    ip netns del tera-server 2>/dev/null || true
    ip netns del tera-router 2>/dev/null || true
}
trap cleanup EXIT
cleanup 2>/dev/null || true

# ---- topology ----
ip netns add tera-client
ip netns add tera-server
ip netns add tera-router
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
# static gateway MACs: correct for the kernel phase too, mandatory for teraplane
$CL ip neigh replace 10.1.0.1 lladdr $CMAC dev cveth1 nud permanent
$SV ip neigh replace 10.2.0.1 lladdr $SMAC dev sveth1 nud permanent

offloads() { # offloads on|off — toggles segmentation/checksum offloads everywhere
    local v=$1
    $CL ethtool -K cveth1 tso $v gso $v gro $v tx $v >/dev/null 2>&1 || true
    $SV ethtool -K sveth1 tso $v gso $v gro $v tx $v >/dev/null 2>&1 || true
    $RT ethtool -K cveth0 tso $v gso $v gro $v tx $v >/dev/null 2>&1 || true
    $RT ethtool -K sveth0 tso $v gso $v gro $v tx $v >/dev/null 2>&1 || true
}

$SV iperf3 -s -D
sleep 0.5

tcp_gbps() {
    $CL iperf3 -c 10.2.0.2 -t $DUR -J | python3 -c \
      'import json,sys; d=json.load(sys.stdin); print("%.2f" % (d["end"]["sum_received"]["bits_per_second"]/1e9))'
}
udp_mpps() { # 64-byte UDP payload flood, report received pps
    $CL iperf3 -c 10.2.0.2 -u -b 0 -l 64 -t $DUR -J | python3 -c \
      'import json,sys; d=json.load(sys.stdin); s=d["end"]["sum"]; print("%.3f" % (s["packets"]*(1-s["lost_percent"]/100.0)/s["seconds"]/1e6))'
}

kernel_on()  { $RT ip addr add 10.1.0.1/16 dev cveth0; $RT ip addr add 10.2.0.1/16 dev sveth0; $RT sysctl -qw net.ipv4.ip_forward=1; }
kernel_off() { $RT ip addr del 10.1.0.1/16 dev cveth0; $RT ip addr del 10.2.0.1/16 dev sveth0; $RT sysctl -qw net.ipv4.ip_forward=0; }

echo "=== phase 1: kernel forwarding ==="
kernel_on
offloads on
$CL ping -c 2 -W 2 10.2.0.2 >/dev/null || { echo "kernel path broken"; exit 1; }
K_ON=$(tcp_gbps)
echo "kernel, offloads on : $K_ON Gbps"
offloads off
K_OFF=$(tcp_gbps)
K_UDP=$(udp_mpps)
echo "kernel, offloads off: $K_OFF Gbps, udp64 $K_UDP Mpps"
kernel_off

echo "=== phase 2: teraplane forwarding (AF_PACKET, offloads off) ==="
teraplane_tcp() { # $1 = mode, $2 = frame size
    $RT "$BIN/router" -mode "$1" -frame-size "$2" \
        -port cveth0,10.1.0.0/16,$CLMAC \
        -port sveth0,10.2.0.0/16,$SVMAC > "/tmp/tera-router-$1-$2.log" 2>&1 &
    local pid=$!
    sleep 0.5
    $CL ping -c 2 -W 2 10.2.0.2 >/dev/null || { echo "teraplane path broken (see /tmp/tera-router-$1-$2.log)"; kill $pid; exit 1; }
    local g; g=$(tcp_gbps)
    echo "$g"
    kill -INT $pid 2>/dev/null; wait $pid 2>/dev/null || true
}
G_V256=$(teraplane_tcp vector 256)
echo "teraplane vector/256     : $G_V256 Gbps"
G_V64=$(teraplane_tcp vector 64)
echo "teraplane vector/64      : $G_V64 Gbps"
G_S256=$(teraplane_tcp scalar 256)
echo "teraplane scalar/256     : $G_S256 Gbps"

# udp pps through teraplane vector/256
$RT "$BIN/router" -mode vector -frame-size 256 \
    -port cveth0,10.1.0.0/16,$CLMAC \
    -port sveth0,10.2.0.0/16,$SVMAC > /tmp/tera-router-udp.log 2>&1 &
RPID=$!
sleep 0.5
G_UDP=$(udp_mpps)
kill -INT $RPID 2>/dev/null; wait $RPID 2>/dev/null || true

echo
echo "=== summary (iperf3, single TCP stream / udp64 flood, ${DUR}s each) ==="
printf '%-28s %10s %12s\n' "config" "TCP Gbps" "UDP64 Mpps"
printf '%-28s %10s %12s\n' "kernel (offloads on)"  "$K_ON"  "-"
printf '%-28s %10s %12s\n' "kernel (offloads off)" "$K_OFF" "$K_UDP"
printf '%-28s %10s %12s\n' "teraplane vector/256"     "$G_V256" "$G_UDP"
printf '%-28s %10s %12s\n' "teraplane vector/64"      "$G_V64" "-"
printf '%-28s %10s %12s\n' "teraplane scalar/256"     "$G_S256" "-"
