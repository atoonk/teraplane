#!/bin/bash
# A kernel network namespace that acts as the dataplane's internet gateway.
#
# `transport dataplane` puts Tailscale's outer UDP on the forwarding plane, so
# the dataplane itself must be able to reach the internet: netcheck/STUN and the
# public endpoints of remote peers are UDP and now leave through our FIB. On a
# lab box whose only dataplane interface is a private VLAN, they die as
# `drop no-route` and the node never learns its own endpoints.
#
# This gives the dataplane a real default route without handing the datapath
# back to the host: a namespace holds the NAT gateway, the dataplane owns one
# end of a veth, and the namespace masquerades onward to the box's uplink.
#
#     [ dataplane ] tpwan ==veth== wan-dp [ ns tsgw ] wan-up ==veth== tpwan-h [ host ] eno1 -> internet
#                   (no kernel IP)  10.99.0.1/30      10.99.1.2/30   10.99.1.1/30
#                    10.99.0.2/30 (dataplane-owned)
#
# LAN peers are unaffected: 192.168.0.0/24 stays connected on vlan.2131, so a
# peer on the same segment is still reached directly. Only the default route,
# meaning the internet, goes through the namespace.
#
# Usage: natgw-ns.sh up | down | status

set -u

NS=tsgw
DP_IF=tpwan      # host-side veth the dataplane taps (kernel keeps NO address)
DP_PEER=wan-dp   # namespace side, the dataplane's next hop
UP_NS=wan-up     # namespace uplink
UP_HOST=tpwan-h  # host side of the uplink
DP_NET=10.99.0
UP_NET=10.99.1
DP_ADDR=10.99.0.2   # programmed on the dataplane, not on the kernel
GW_ADDR=10.99.0.1
TS_SRC=${TS_SRC:-192.168.0.11}   # dataplane address the tunnel sources from
UPLINK=${UPLINK:-eno1}

need_root() { [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }; }

do_up() {
	need_root
	do_down >/dev/null 2>&1

	ip netns add "$NS"
	ip link add "$DP_IF" type veth peer name "$DP_PEER"
	ip link add "$UP_HOST" type veth peer name "$UP_NS"
	ip link set "$DP_PEER" netns "$NS"
	ip link set "$UP_NS" netns "$NS"

	# Offloads off on every veth end we tap or forward through. A tapped netdev
	# that hands up GRO super-packets is rejected as bad-length and looks exactly
	# like packet loss; partial checksums break NAT rewrites the same way.
	for i in "$DP_IF" "$UP_HOST"; do
		ethtool -K "$i" rx off tx off tso off gso off gro off lro off >/dev/null 2>&1
		ip link set "$i" up
	done
	for i in "$DP_PEER" "$UP_NS"; do
		ip netns exec "$NS" ethtool -K "$i" rx off tx off tso off gso off gro off lro off >/dev/null 2>&1
	done

	ip addr add "$UP_NET.1/30" dev "$UP_HOST"

	ip netns exec "$NS" ip link set lo up
	ip netns exec "$NS" ip addr add "$DP_NET.1/30" dev "$DP_PEER"
	ip netns exec "$NS" ip addr add "$UP_NET.2/30" dev "$UP_NS"
	ip netns exec "$NS" ip link set "$DP_PEER" up
	ip netns exec "$NS" ip link set "$UP_NS" up
	ip netns exec "$NS" ip route add default via "$UP_NET.1"
	# Return path for the address the tunnel sources from: replies are un-NAT'd
	# back to it and must be routed at the dataplane, not at the host.
	ip netns exec "$NS" ip route add "$TS_SRC/32" via "$DP_ADDR"
	ip netns exec "$NS" sysctl -qw net.ipv4.ip_forward=1
	ip netns exec "$NS" sysctl -qw net.ipv4.conf.all.rp_filter=0
	ip netns exec "$NS" sysctl -qw net.ipv4.conf.default.rp_filter=0
	ip netns exec "$NS" iptables -t nat -A POSTROUTING -o "$UP_NS" -j MASQUERADE

	# Host: forward and masquerade the namespace onward to the real uplink.
	sysctl -qw net.ipv4.ip_forward=1
	sysctl -qw "net.ipv4.conf.$DP_IF.rp_filter=0" 2>/dev/null
	iptables -t nat -C POSTROUTING -s "$UP_NET.0/30" -o "$UPLINK" -j MASQUERADE 2>/dev/null ||
		iptables -t nat -A POSTROUTING -s "$UP_NET.0/30" -o "$UPLINK" -j MASQUERADE
	iptables -C FORWARD -i "$UP_HOST" -j ACCEPT 2>/dev/null ||
		iptables -I FORWARD -i "$UP_HOST" -j ACCEPT
	iptables -C FORWARD -o "$UP_HOST" -j ACCEPT 2>/dev/null ||
		iptables -I FORWARD -o "$UP_HOST" -j ACCEPT

	# The dataplane owns tpwan. The kernel still sees a copy on that netdev and
	# would happily forward it (ip_forward is on for the gateway), so blind the
	# host stack to it. AF_PACKET taps below netfilter, so the dataplane is
	# unaffected by these rules.
	iptables -C INPUT -i "$DP_IF" -j DROP 2>/dev/null || iptables -I INPUT -i "$DP_IF" -j DROP
	iptables -C FORWARD -i "$DP_IF" -j DROP 2>/dev/null || iptables -I FORWARD -i "$DP_IF" -j DROP

	echo "up: dataplane gateway $GW_ADDR, program $DP_ADDR/30 + default route on $DP_IF"
	ip netns exec "$NS" ping -c1 -W2 1.1.1.1 >/dev/null 2>&1 &&
		echo "ok: namespace reaches the internet" ||
		echo "WARN: namespace cannot reach the internet (check UPLINK=$UPLINK)"
}

do_down() {
	need_root
	iptables -t nat -D POSTROUTING -s "$UP_NET.0/30" -o "$UPLINK" -j MASQUERADE 2>/dev/null
	iptables -D FORWARD -i "$UP_HOST" -j ACCEPT 2>/dev/null
	iptables -D FORWARD -o "$UP_HOST" -j ACCEPT 2>/dev/null
	iptables -D INPUT -i "$DP_IF" -j DROP 2>/dev/null
	iptables -D FORWARD -i "$DP_IF" -j DROP 2>/dev/null
	ip netns del "$NS" 2>/dev/null
	ip link del "$DP_IF" 2>/dev/null
	ip link del "$UP_HOST" 2>/dev/null
	echo "down"
}

do_status() {
	echo "--- host ---"
	ip -br a show "$DP_IF" 2>/dev/null || echo "$DP_IF: absent"
	ip -br a show "$UP_HOST" 2>/dev/null || echo "$UP_HOST: absent"
	echo "--- ns $NS ---"
	ip netns exec "$NS" ip -br a 2>/dev/null || { echo "absent"; return; }
	ip netns exec "$NS" ip route
	echo "--- nat counters ---"
	ip netns exec "$NS" iptables -t nat -vnL POSTROUTING
}

case "${1:-}" in
up) do_up ;;
down) do_down ;;
status) do_status ;;
*) echo "usage: $0 up|down|status" >&2; exit 1 ;;
esac
