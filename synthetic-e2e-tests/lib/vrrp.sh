#!/usr/bin/env bash
# Helpers for the VRRP labs. Source after common.sh.
#
# A VRRP LAN here is a Linux bridge in a namespace of its own (the "switch"),
# with one port for every router and host. The switch namespace has IPv6 off,
# so the bridge's kernel puts nothing of its own on the LAN, and multicast
# snooping off, so advertisements reach every port the way they do on a
# switch that floods 224.0.0.18 and ff02::12.

VRRPDUMP="$COMMON_DIR/../tools/vrrpdump.py"

# vrswitch <ns> <bridge>... : the switch namespace and its LANs.
vrswitch() {
	local ns="$1" br; shift
	nsadd "$ns"
	ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
	for br in "$@"; do
		ip -n "$ns" link add "$br" type bridge mcast_snooping 0 forward_delay 0
		ip -n "$ns" link set "$br" up
	done
}

# vrport <rootif> <switch-ns> <port> <bridge> : a router's link into a LAN.
# Teraplane takes <rootif>; the host's kernel still owns it, so IPv6 and ARP
# are off there and the kernel sends nothing from the router's MAC.
vrport() {
	vlink "$1" "$2" "$3"
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"
	ip link set "$1" arp off
	ip -n "$2" link set "$3" master "$4"
}

# vrhost <ns> <switch-ns> <port> <bridge> <cidr4> <gw4> <cidr6> <gw6> : a host
# on a LAN, on eth0, with the virtual router as its default gateway.
vrhost() {
	local ns="$1" sw="$2" port="$3" br="$4"
	nsadd "$ns"
	ip -n "$sw" link add "$port" type veth peer name eth0 netns "$ns"
	ip -n "$sw" link set "$port" master "$br"
	ip -n "$sw" link set "$port" up
	ip netns exec "$ns" ethtool -K eth0 tx off rx off >/dev/null 2>&1
	ip netns exec "$sw" ethtool -K "$port" tx off rx off >/dev/null 2>&1
	ip -n "$ns" link set eth0 up
	ip -n "$ns" addr add "$5" dev eth0
	ip -n "$ns" route add default via "$6"
	ip -n "$ns" -6 addr add "$7" dev eth0 nodad
	ip -n "$ns" -6 route add default via "$8"
}

# vr_field <socket> <interface> <vrid> <ipv4|ipv6> <path> : one field of one
# virtual router from `show vrrp`, e.g. state, priority, active.address,
# counters.becameActive. Prints nothing when there is no such router or field.
vr_field() {
	rc "$1" -json show vrrp 2>/dev/null | python3 -c '
import json, sys
ifname, vrid, fam, path = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
for r in json.load(sys.stdin).get("routers") or []:
    if r["interface"] != ifname or r["vrid"] != vrid or r["family"] != fam:
        continue
    v = r
    for k in path.split("."):
        v = v.get(k) if isinstance(v, dict) else None
    print("" if v is None else str(v).lower() if isinstance(v, bool) else v)
' "$2" "$3" "$4" "$5"
}

# vr_is <socket> <interface> <vrid> <family> <path> <want> : for wait_for.
vr_is() { [ "$(vr_field "$1" "$2" "$3" "$4" "$5")" = "$6" ]; }

# vr_tracks <socket> <interface> <vrid> <ipv4|ipv6> : what that virtual router
# tracks, one word per interface in configured order: <name>:<up|down>:<n>,
# where n is the decrement and 0 means it leaves the group. Empty for none.
vr_tracks() {
	rc "$1" -json show vrrp 2>/dev/null | python3 -c '
import json, sys
ifname, vrid, fam = sys.argv[1], int(sys.argv[2]), sys.argv[3]
for r in json.load(sys.stdin).get("routers") or []:
    if r["interface"] == ifname and r["vrid"] == vrid and r["family"] == fam:
        print(" ".join("%s:%s:%d" % (t["interface"], "up" if t.get("linkUp") else "down", t.get("decrement", 0)) for t in r.get("tracks") or []))
' "$2" "$3" "$4"
}

# vr_drops <socket> : frames dropped because they were addressed to the MAC
# of a virtual router this router is not the Active Router of.
vr_drops() {
	rc "$1" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1 == "drop" && $2 == "vrrp-not-active" { n = $3 } END { print n + 0 }'
}

# vdump <pcap> [src-mac] : the VRRP, ARP and neighbor-advertisement frames in
# a capture, one line each (tools/vrrpdump.py says what a line holds).
vdump() { python3 "$VRRPDUMP" "$@" 2>/dev/null; }

# vcount <pcap> <ERE> [src-mac] : how many of those lines match.
vcount() { vdump "$1" ${3:+"$3"} | grep -cE -- "$2"; }

# pingloss <ns> <dst> <seconds> <out> : ping every 20 ms for that long, in the
# background. lost_pings <out> then waits for that ping to end and sets LOST
# to how many went unanswered (-1 when ping printed no summary). Call it
# plainly, not in $( ): a subshell cannot wait for the ping.
declare -A _PINGS
pingloss() {
	ip netns exec "$1" ping -n -D -i 0.02 -w "$3" -W 1 "$2" >"$4" 2>&1 &
	_PINGS[$4]=$!
}
lost_pings() {
	wait "${_PINGS[$1]}" 2>/dev/null
	LOST=$(awk '/packets transmitted/ { print $1 - $4; found = 1 } END { if (!found) print -1 }' "$1")
}
