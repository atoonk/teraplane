#!/bin/bash
# Head-to-head: Tailscale INSIDE Teraplane vs regular tailscaled, same machine.
#
# Four contenders forward the same client -> server path, each as a pair of
# subnet routers joined by a dedicated ciphertext veth. The topology is
# identical for every arm; only the router implementation changes:
#
#   [cli ns] -veth- [router A] =veth (ciphertext)= [router B] -veth- [srv ns]
#
#   tera  : two teraplane instances, `driver tailscale`, transport dataplane
#   stock : two tailscaled in netns, kernel TUN + ip_forward
#   stock-usernet : same but --tun=userspace-networking (netstack forwarding)
#
# Subnets (distinct per pair so all nodes can stay registered simultaneously):
#   tera  A advertises 10.0.0.0/24, B advertises 10.1.0.0/24
#   stock A advertises 10.2.0.0/24, B advertises 10.3.0.0/24
#
# One-time: each node's advertised route must be approved in the tailnet admin
# console (nodes: h2h-tera-a/b, h2h-stock-a/b).
#
# Usage:
#   head2head.sh up-tera      build + start the two teraplane instances
#   head2head.sh up-stock     build the stock netns pair (kernel mode)
#   head2head.sh usernet      restart the stock pair in userspace-networking mode
#   head2head.sh kernelnet    restart the stock pair in kernel mode
#   head2head.sh rung0        no-tunnel routed baseline through the tera pair
#   head2head.sh bench <cli-ns> <target-ip> <label>   3x iperf3 + cpu sample
#   head2head.sh status
#   head2head.sh down
#
# Env: TS_AUTHKEY_FILE (default /tmp/ts-test/authkey), UPLINK (default eno1)

set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RUN=/tmp/ts-test/h2h
# TS_AUTHKEY_FILE is the one env name for the key file across every script in
# this directory (subnet-router.sh uses it too). The key stays outside the repo.
TS_AUTHKEY_FILE=${TS_AUTHKEY_FILE:-/tmp/ts-test/authkey}
UPLINK=${UPLINK:-eno1}
TSD=${TSD:-/tmp/ts-test/tailscaled}
TSC=${TSC:-/tmp/ts-test/tailscale}

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
mkdir -p "$RUN"

offload_off() { ethtool -K "$1" tx off rx off gso off gro off tso off >/dev/null 2>&1; }
ns_offload_off() { ip netns exec "$1" ethtool -K "$2" tx off rx off gso off gro off tso off >/dev/null 2>&1; }

# --- internet gateway namespace for one DATAPLANE instance (STUN/direct UDP
# leave through the teraplane FIB, so the dataplane needs a default route).
# gw_up <name> <subnet24> <dpaddr-last-octet> <ts-src>   e.g. gw_up h2hgwA 10.98.0 2 192.168.100.1
gw_up() {
	local ns=$1 net=$2 dp="$2.$3" tssrc=$4 hostif="$1h" nsif="$1n" upif="$1u" uphost="$1uh"
	ip netns del "$ns" 2>/dev/null
	ip link del "$hostif" 2>/dev/null; ip link del "$uphost" 2>/dev/null
	ip netns add "$ns"
	ip link add "$hostif" type veth peer name "$nsif"
	ip link add "$uphost" type veth peer name "$upif"
	ip link set "$nsif" netns "$ns"; ip link set "$upif" netns "$ns"
	offload_off "$hostif"; offload_off "$uphost"
	ns_offload_off "$ns" "$nsif"; ns_offload_off "$ns" "$upif"
	ip link set "$hostif" up; ip link set "$uphost" up
	ip addr add "$net.9/29" dev "$uphost" 2>/dev/null   # host side of the uplink /29
	ip netns exec "$ns" ip link set lo up
	ip netns exec "$ns" ip addr add "$net.1/29" dev "$nsif"
	ip netns exec "$ns" ip addr add "$net.10/29" dev "$upif"
	ip netns exec "$ns" ip link set "$nsif" up
	ip netns exec "$ns" ip link set "$upif" up
	ip netns exec "$ns" ip route add default via "$net.9"
	ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0
	ip netns exec "$ns" iptables -t nat -A POSTROUTING -o "$upif" -j MASQUERADE
	# replies to the tunnel's source address route back at the dataplane
	ip netns exec "$ns" ip route add "$tssrc/32" via "$dp" 2>/dev/null
	sysctl -qw net.ipv4.ip_forward=1
	iptables -t nat -C POSTROUTING -s "$net.8/29" -o "$UPLINK" -j MASQUERADE 2>/dev/null ||
		iptables -t nat -A POSTROUTING -s "$net.8/29" -o "$UPLINK" -j MASQUERADE
	iptables -C FORWARD -i "$uphost" -j ACCEPT 2>/dev/null || iptables -I FORWARD -i "$uphost" -j ACCEPT
	iptables -C FORWARD -o "$uphost" -j ACCEPT 2>/dev/null || iptables -I FORWARD -o "$uphost" -j ACCEPT
	# blind the host stack to the dataplane-owned veth (teraplane taps it below netfilter)
	iptables -C INPUT -i "$hostif" -j DROP 2>/dev/null || iptables -I INPUT -i "$hostif" -j DROP
	iptables -C FORWARD -i "$hostif" -j DROP 2>/dev/null || iptables -I FORWARD -i "$hostif" -j DROP
}

# --- client/server namespace: ns_edge <ns> <hostif> <nsaddr/24> <gw>
ns_edge() {
	local ns=$1 hostif=$2 addr=$3 gw=$4
	ip netns del "$ns" 2>/dev/null; ip link del "$hostif" 2>/dev/null
	ip netns add "$ns"
	ip link add "$hostif" type veth peer name eth0 netns "$ns"
	offload_off "$hostif"; ns_offload_off "$ns" eth0
	ip link set "$hostif" up
	ip netns exec "$ns" ip link set lo up
	ip netns exec "$ns" ip link set eth0 up
	ip netns exec "$ns" ip addr add "$addr" dev eth0
	ip netns exec "$ns" ip route add default via "$gw"
}

up_tera() {
	echo "== teraplane pair =="
	for f in teraA teraB; do
		[ -f "$RUN/$f.pid" ] && kill "$(cat "$RUN/$f.pid")" 2>/dev/null
	done
	pkill -f "h2h/rung[0]" 2>/dev/null; pkill -f "h2h/tera[A].conf" 2>/dev/null; pkill -f "h2h/tera[B].conf" 2>/dev/null
	sleep 2
	# ciphertext link between the two instances (dataplane-owned on both ends)
	ip link del h2hlinkA 2>/dev/null
	ip link add h2hlinkA type veth peer name h2hlinkB
	offload_off h2hlinkA; offload_off h2hlinkB
	ip link set h2hlinkA up; ip link set h2hlinkB up
	iptables -C INPUT -i h2hlinkA -j DROP 2>/dev/null || iptables -I INPUT -i h2hlinkA -j DROP
	iptables -C INPUT -i h2hlinkB -j DROP 2>/dev/null || iptables -I INPUT -i h2hlinkB -j DROP

	ns_edge h2hcli h2hcA "10.0.0.10/24" 10.0.0.1
	ns_edge h2hsrv h2hcB "10.1.0.10/24" 10.1.0.1
	iptables -C INPUT -i h2hcA -j DROP 2>/dev/null || iptables -I INPUT -i h2hcA -j DROP
	iptables -C INPUT -i h2hcB -j DROP 2>/dev/null || iptables -I INPUT -i h2hcB -j DROP

	gw_up h2hgwA 10.98.0 2 192.168.100.1
	gw_up h2hgwB 10.97.0 2 192.168.100.2

	mkdir -p "$RUN/teraA" "$RUN/teraB"
	cat >"$RUN/teraA.conf" <<EOF
system { hostname h2h-tera-a; }
interfaces {
    h2hcA    { driver afpacket; address 10.0.0.1/24;       cores [ 2 ]; }
    h2hlinkA { driver afpacket; address 192.168.100.1/24;  cores [ 2 ]; }
    h2hgwAh  { driver afpacket; address 10.98.0.2/29;      cores [ 2 ]; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname h2h-tera-a;
            auth-key-file $TS_AUTHKEY_FILE;
            state-dir $RUN/teraA/ts;
            advertise-routes [ 10.0.0.0/24 ];
            accept-routes;
            port 42001;
            transport dataplane;
            transport-address 192.168.100.1;
            no-transport-checksum;
        }
    }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.98.0.1; } } }
EOF
	cat >"$RUN/teraB.conf" <<EOF
system { hostname h2h-tera-b; }
interfaces {
    h2hcB    { driver afpacket; address 10.1.0.1/24;       cores [ 4 ]; }
    h2hlinkB { driver afpacket; address 192.168.100.2/24;  cores [ 4 ]; }
    h2hgwBh  { driver afpacket; address 10.97.0.2/29;      cores [ 4 ]; }
    ts0 {
        driver tailscale;
        tailscale {
            hostname h2h-tera-b;
            auth-key-file $TS_AUTHKEY_FILE;
            state-dir $RUN/teraB/ts;
            advertise-routes [ 10.1.0.0/24 ];
            accept-routes;
            port 42002;
            transport dataplane;
            transport-address 192.168.100.2;
            no-transport-checksum;
        }
    }
}
routing { table main { route 0.0.0.0/0 { next-hop 10.97.0.1; } } }
EOF
	"$REPO/bin/teraplane" -config "$RUN/teraA.conf" -socket "$RUN/teraA.sock" -state-dir "" -log-level error >"$RUN/teraA.log" 2>&1 &
	echo $! >"$RUN/teraA.pid"
	"$REPO/bin/teraplane" -config "$RUN/teraB.conf" -socket "$RUN/teraB.sock" -state-dir "" -log-level error >"$RUN/teraB.log" 2>&1 &
	echo $! >"$RUN/teraB.pid"
	ip netns exec h2hsrv iperf3 -s -D --logfile "$RUN/iperf-srv.log" 2>/dev/null
	echo "started; wait ~30s then: $0 status"
}

up_stock() {
	echo "== stock pair (kernel mode) =="
	for side in A B; do
		ns=h2hts$side
		ip netns del $ns 2>/dev/null
		ip netns add $ns
		ip netns exec $ns ip link set lo up
		ip netns exec $ns sysctl -qw net.ipv4.ip_forward=1
		# uplink for control/DERP/STUN
		hostif=h2hup$side
		ip link del $hostif 2>/dev/null
		ip link add $hostif type veth peer name up0 netns $ns
		offload_off $hostif; ns_offload_off $ns up0
		ip link set $hostif up
		if [ $side = A ]; then unet=10.96.0; else unet=10.95.0; fi
		ip addr add $unet.1/30 dev $hostif
		ip netns exec $ns ip addr add $unet.2/30 dev up0
		ip netns exec $ns ip link set up0 up
		ip netns exec $ns ip route add default via $unet.1
		iptables -t nat -C POSTROUTING -s $unet.0/30 -o "$UPLINK" -j MASQUERADE 2>/dev/null ||
			iptables -t nat -A POSTROUTING -s $unet.0/30 -o "$UPLINK" -j MASQUERADE
		iptables -C FORWARD -i $hostif -j ACCEPT 2>/dev/null || iptables -I FORWARD -i $hostif -j ACCEPT
		iptables -C FORWARD -o $hostif -j ACCEPT 2>/dev/null || iptables -I FORWARD -o $hostif -j ACCEPT
		mkdir -p "$RUN/stock$side"
	done
	# The two uplinks must never carry A<->B traffic (the ciphertext belongs on
	# the dedicated link below), or disco may validate the host-forwarded path.
	iptables -C FORWARD -i h2hupA -o h2hupB -j DROP 2>/dev/null || iptables -I FORWARD -i h2hupA -o h2hupB -j DROP
	iptables -C FORWARD -i h2hupB -o h2hupA -j DROP 2>/dev/null || iptables -I FORWARD -i h2hupB -o h2hupA -j DROP
	# ciphertext link between the two stock netns
	ip netns exec h2htsA ip link del h2hslA 2>/dev/null
	ip link del h2hslA 2>/dev/null
	ip link add h2hslA type veth peer name h2hslB
	ip link set h2hslA netns h2htsA; ip link set h2hslB netns h2htsB
	ns_offload_off h2htsA h2hslA; ns_offload_off h2htsB h2hslB
	ip netns exec h2htsA ip addr add 192.168.101.1/24 dev h2hslA
	ip netns exec h2htsB ip addr add 192.168.101.2/24 dev h2hslB
	ip netns exec h2htsA ip link set h2hslA up
	ip netns exec h2htsB ip link set h2hslB up
	# client/server namespaces hang off the stock routers (router netns owns
	# the gateway end, so no host-side interface exists at all)
	for side in A B; do
		if [ $side = A ]; then cns=h2hcli2 net=10.2.0; else cns=h2hsrv2 net=10.3.0; fi
		rns=h2hts$side
		ip netns del $cns 2>/dev/null
		ip netns add $cns
		ip link add h2hc2$side netns $rns type veth peer name eth0 netns $cns
		ns_offload_off $rns h2hc2$side; ns_offload_off $cns eth0
		ip netns exec $rns ip addr add $net.1/24 dev h2hc2$side
		ip netns exec $rns ip link set h2hc2$side up
		ip netns exec $cns ip link set lo up
		ip netns exec $cns ip addr add $net.10/24 dev eth0
		ip netns exec $cns ip link set eth0 up
		ip netns exec $cns ip route add default via $net.1
	done
	ip netns exec h2hsrv2 iperf3 -s -D --logfile "$RUN/iperf-srv2.log" 2>/dev/null
	start_stock_kernel
}

stock_up_flags() { # echo --authkey only when this side has never registered
	[ -f "$RUN/stock$1.registered" ] || echo "--authkey=$(cat "$TS_AUTHKEY_FILE")"
}

start_stock_kernel() {
	stop_stock
	ip netns exec h2htsA "$TSD" --state="$RUN/stockA/state.json" --socket="$RUN/stockA.sock" --tun=tsh2hA --port=42003 >"$RUN/stockA.log" 2>&1 &
	echo $! >"$RUN/stockA.pid"
	ip netns exec h2htsB "$TSD" --state="$RUN/stockB/state.json" --socket="$RUN/stockB.sock" --tun=tsh2hB --port=42004 >"$RUN/stockB.log" 2>&1 &
	echo $! >"$RUN/stockB.pid"
	sleep 6
	timeout 60 "$TSC" --socket="$RUN/stockA.sock" up $(stock_up_flags A) --hostname=h2h-stock-a --advertise-routes=10.2.0.0/24 --accept-routes --accept-dns=false 2>&1 | tail -1 && touch "$RUN/stockA.registered"
	timeout 60 "$TSC" --socket="$RUN/stockB.sock" up $(stock_up_flags B) --hostname=h2h-stock-b --advertise-routes=10.3.0.0/24 --accept-routes --accept-dns=false 2>&1 | tail -1 && touch "$RUN/stockB.registered"
	echo "stock pair up (kernel mode)"
}

start_stock_usernet() {
	stop_stock
	ip netns exec h2htsA "$TSD" --tun=userspace-networking --state="$RUN/stockA/state.json" --socket="$RUN/stockA.sock" --port=42003 >"$RUN/stockA.log" 2>&1 &
	echo $! >"$RUN/stockA.pid"
	ip netns exec h2htsB "$TSD" --tun=userspace-networking --state="$RUN/stockB/state.json" --socket="$RUN/stockB.sock" --port=42004 >"$RUN/stockB.log" 2>&1 &
	echo $! >"$RUN/stockB.pid"
	sleep 6
	timeout 60 "$TSC" --socket="$RUN/stockA.sock" up $(stock_up_flags A) --hostname=h2h-stock-a --advertise-routes=10.2.0.0/24 --accept-routes --accept-dns=false 2>&1 | tail -1 && touch "$RUN/stockA.registered"
	timeout 60 "$TSC" --socket="$RUN/stockB.sock" up $(stock_up_flags B) --hostname=h2h-stock-b --advertise-routes=10.3.0.0/24 --accept-routes --accept-dns=false 2>&1 | tail -1 && touch "$RUN/stockB.registered"
	echo "stock pair up (userspace-networking mode)"
}

stop_stock() {
	for side in A B; do
		[ -f "$RUN/stock$side.pid" ] && kill "$(cat "$RUN/stock$side.pid")" 2>/dev/null
	done
	sleep 2
}

rung0() {
	# No-tunnel baseline: the same two instances and veths, plain static routing
	# across the link. Measures the rig's 4-afpacket-hop ceiling.
	for f in teraA teraB; do
		[ -f "$RUN/$f.pid" ] && kill "$(cat "$RUN/$f.pid")" 2>/dev/null
	done
	sleep 2
	cat >"$RUN/rung0A.conf" <<EOF
system { hostname h2h-rung0-a; }
interfaces {
    h2hcA    { driver afpacket; address 10.0.0.1/24;      cores [ 2 ]; }
    h2hlinkA { driver afpacket; address 192.168.100.1/24; cores [ 2 ]; }
}
routing { table main { route 10.1.0.0/24 { next-hop 192.168.100.2; } } }
EOF
	cat >"$RUN/rung0B.conf" <<EOF
system { hostname h2h-rung0-b; }
interfaces {
    h2hcB    { driver afpacket; address 10.1.0.1/24;      cores [ 4 ]; }
    h2hlinkB { driver afpacket; address 192.168.100.2/24; cores [ 4 ]; }
}
routing { table main { route 10.0.0.0/24 { next-hop 192.168.100.1; } } }
EOF
	"$REPO/bin/teraplane" -config "$RUN/rung0A.conf" -socket "$RUN/teraA.sock" -state-dir "" -log-level error >"$RUN/rung0A.log" 2>&1 &
	echo $! >"$RUN/teraA.pid"
	"$REPO/bin/teraplane" -config "$RUN/rung0B.conf" -socket "$RUN/teraB.sock" -state-dir "" -log-level error >"$RUN/rung0B.log" 2>&1 &
	echo $! >"$RUN/teraB.pid"
	sleep 5
	bench h2hcli 10.1.0.10 rung0
}

bench() {
	local ns=$1 target=$2 label=$3
	echo "== $label: iperf3 -> $target from $ns =="
	ip netns exec "$ns" ping -c 3 -W 2 "$target" >/dev/null 2>&1 || echo "WARN: ping failed"
	( mpstat 5 2 >"$RUN/mpstat-$label.txt" 2>/dev/null & )
	for i in 1 2 3; do
		ip netns exec "$ns" iperf3 -c "$target" -t 10 -i 0 2>&1 |
			awk -v l="$label" -v i="$i" '/sender/{print l" run"i": "$7" "$8"  retr "$9}'
		sleep 2
	done
	awk '/Average/ && $2=="all"{printf "  cpu busy (all): %.0f%% of 12 cores\n", 100-$NF}' "$RUN/mpstat-$label.txt" 2>/dev/null
}

status() {
	for i in teraA teraB; do
		[ -S "$RUN/$i.sock" ] && "$REPO/bin/teractl" -socket "$RUN/$i.sock" show tailscale 2>/dev/null | head -2
	done
	for s in stockA stockB; do
		[ -S "$RUN/$s.sock" ] && "$TSC" --socket="$RUN/$s.sock" status 2>/dev/null | head -1
	done
}

down() {
	for f in teraA teraB stockA stockB; do
		[ -f "$RUN/$f.pid" ] && kill "$(cat "$RUN/$f.pid")" 2>/dev/null
	done
	sleep 1
	for ns in h2hcli h2hsrv h2hcli2 h2hsrv2 h2htsA h2htsB h2hgwA h2hgwB; do ip netns del $ns 2>/dev/null; done
	for l in h2hlinkA h2hcA h2hcB h2hgwAh h2hgwBh h2hgwAuh h2hgwBuh h2hupA h2hupB; do ip link del $l 2>/dev/null; done
	echo down
}

case "${1:-}" in
up-tera) up_tera ;;
rung0) rung0 ;;
up-stock) up_stock ;;
usernet) start_stock_usernet ;;
kernelnet) start_stock_kernel ;;
bench) bench "$2" "$3" "$4" ;;
status) status ;;
down) down ;;
*) echo "usage: $0 up-tera|up-stock|usernet|kernelnet|bench <ns> <ip> <label>|status|down" >&2; exit 1 ;;
esac
