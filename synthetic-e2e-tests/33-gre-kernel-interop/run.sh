#!/usr/bin/env bash
# 33 — GRE interoperability with the Linux kernel. A teraplane GRE tunnel terminates
# against a real kernel GRE endpoint (ip tunnel ... mode gre) in a namespace: a
# host behind teraplane reaches the kernel tunnel's inner address and back. This is a
# real-world interop check (teraplane's GRE header must match RFC 2784 / the kernel).
# The kernel peer also pings teraplane's own addresses through the tunnel, IPv4
# and IPv6: the reply comes back through the tunnel it arrived on.
#
#   hostA 10.0.0.10 ─ e33a teraplane (gre0) ═══ GRE over 192.168.100.0/24 ═══ (kernel gre1) L : inner 10.1.0.1
#         2001:db8:a::10      10.0.0.1 / 2001:db8:a::1                                           2001:db8:b::1
source "$(dirname "$0")/../lib/common.sh"
T=e33
SOCK="$RUNDIR/$T.sock"

# panics_zero <desc> <socket> : the panics row is listed only when there were
# some, so "none" is read off an answer that has the rx row, never off a query
# that failed.
panics_zero() {
	local c
	if c=$(rc "$2" show counters 2>&1) && echo "$c" | grep -qE "^rx +[0-9]+ pkts"; then
		if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "$1: panics nonzero"; else pass "$1: panics counter is zero"; fi
	else
		fail "$1: panics not read, show counters gave no answer"
	fi
}

# GRE kernel module must be loadable
modprobe ip_gre 2>/dev/null || true

section "Topology (teraplane on one side, a Linux kernel GRE peer on the other)"
nsadd $T-ha; nsadd $T-l
vlink ${T}a  $T-ha eth0        # hostA behind teraplane
vlink ${T}u  $T-l  ueth        # underlay: root end (teraplane afpacket) <-> netns L (kernel)
innns $T-ha ip addr add 10.0.0.10/24 dev eth0; innns $T-ha ip route add default via 10.0.0.1
innns $T-ha ip -6 addr add 2001:db8:a::10/64 dev eth0 nodad; innns $T-ha ip -6 route add default via 2001:db8:a::1
# the kernel GRE peer
innns $T-l ip addr add 192.168.100.2/24 dev ueth
innns $T-l ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64 2>/dev/null
innns $T-l ip addr add 10.1.0.1/24 dev gre1
innns $T-l ip link set gre1 up
innns $T-l ip route add 10.0.0.0/24 dev gre1
innns $T-l ip -6 addr add 2001:db8:b::1/64 dev gre1 nodad
innns $T-l ip -6 route add 2001:db8:a::/64 dev gre1
# addresses teraplane has NO route to, to ping from (the reply can only return
# through the tunnel the request arrived on)
innns $T-l ip addr add 198.51.100.7/32 dev lo
innns $T-l ip -6 addr add 2001:db8:77::7/128 dev lo nodad
innns $T-l sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8:a::1/64; }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
    gre0  { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
}
routing { table main {
    route 10.1.0.0/24     { tunnel gre0; }
    route 2001:db8:b::/64 { tunnel gre0; }
} }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "Interop: a host behind teraplane reaches the kernel GRE inner address"
expect_ping "hostA -> 10.1.0.1 (kernel GRE inner) via teraplane's tunnel" $T-ha 10.1.0.1
# and the reverse: the kernel side reaches the host behind teraplane
expect_ping "kernel peer (via gre1) -> hostA 10.0.0.10" $T-l 10.0.0.10

section "The kernel peer pings teraplane's own addresses through the tunnel"
# A tunnel interface has no port. The echo reply used to be sent to the port of
# the interface the request arrived on, which panicked the worker (recovered,
# the batch lost): no reply, and the panics counter moved.
expect_ping  "kernel peer -> 10.0.0.1 (teraplane's own address) through the tunnel"      $T-l 10.0.0.1
expect_ping6 "kernel peer -> 2001:db8:a::1 (teraplane's own address) through the tunnel" $T-l 2001:db8:a::1
# teraplane's own underlay address, asked for through the tunnel. The kernel
# reaches that address directly too, so a rule sends only this ping into gre1;
# without it the ping would cross the underlay bare and pass for another reason.
# The route the kernel picks is checked first, and the tunnel's own packet
# counters after: both pings went out through gre1 and both replies came back
# through it.
innns $T-l ip route add 192.168.100.1/32 dev gre1 table 33; innns $T-l ip rule add from 10.1.0.1 to 192.168.100.1 lookup 33
if innns $T-l ip route get 192.168.100.1 from 10.1.0.1 2>/dev/null | grep -q "dev gre1"; then
	pass "the kernel peer routes 10.1.0.1 -> 192.168.100.1 into gre1"
else
	fail "the kernel peer does not route 10.1.0.1 -> 192.168.100.1 into gre1: $(innns $T-l ip route get 192.168.100.1 from 10.1.0.1 2>&1 | head -1)"
fi
TX0=$(innns $T-l cat /sys/class/net/gre1/statistics/tx_packets); RX0=$(innns $T-l cat /sys/class/net/gre1/statistics/rx_packets)
expect_ok "kernel peer -> 192.168.100.1 (the tunnel source address) through the tunnel" innns $T-l ping -c2 -i0.2 -W2 -I 10.1.0.1 192.168.100.1
TX1=$(innns $T-l cat /sys/class/net/gre1/statistics/tx_packets); RX1=$(innns $T-l cat /sys/class/net/gre1/statistics/rx_packets)
if [ $((TX1 - TX0)) -ge 2 ] && [ $((RX1 - RX0)) -ge 2 ]; then
	pass "gre1 carried them: $((TX1 - TX0)) packets out, $((RX1 - RX0)) back"
else
	fail "gre1 did not carry the two pings and their replies: $((TX1 - TX0)) packets out, $((RX1 - RX0)) back"
fi
innns $T-l ip rule del from 10.1.0.1 to 192.168.100.1 lookup 33
# from a source teraplane has no route to: answered on the tunnel all the same
expect_fail "a ping of 198.51.100.7 from hostA gets no answer (the configuration has no route to it)" innns $T-ha ping -c1 -W1 198.51.100.7
expect_ok "kernel peer, from 198.51.100.7 (no return route) -> 10.0.0.1"           innns $T-l ping -c2 -i0.2 -W2 -I 198.51.100.7 10.0.0.1
expect_ok "kernel peer, from 2001:db8:77::7 (no return route) -> 2001:db8:a::1"    innns $T-l ping -6 -c2 -i0.2 -W2 -I 2001:db8:77::7 2001:db8:a::1
# what the kernel peer reads on a reply: 64. (The tunnel takes one off every
# packet it encapsulates, a locally generated reply included, and the reply is
# written with one more.) ping prints an IPv6 hop limit as ttl= or hlim=.
OUT=$(innns $T-l ping -c1 -W2 10.0.0.1 2>&1)
echo "$OUT" | grep -q "ttl=64" && pass "the kernel peer reads ttl=64 on the IPv4 reply" || fail "IPv4 reply ttl: $(echo "$OUT" | grep -oE 'ttl=[0-9]+' | head -1)"
OUT=$(innns $T-l ping -6 -c1 -W2 2001:db8:a::1 2>&1)
echo "$OUT" | grep -qE "(ttl|hlim)=64" && pass "the kernel peer reads hop limit 64 on the IPv6 reply" || fail "IPv6 reply hop limit: $(echo "$OUT" | grep -oE '(ttl|hlim)=[0-9]+' | head -1)"
# a larger ping, so the reply's checksum covers more than a header
expect_ok "a 1200-byte ping of 10.0.0.1 through the tunnel"      innns $T-l ping -c2 -i0.2 -W2 -s 1200 10.0.0.1
expect_ok "a 1200-byte ping of 2001:db8:a::1 through the tunnel" innns $T-l ping -6 -c2 -i0.2 -W2 -s 1200 2001:db8:a::1
panics_zero "after the pings through the tunnel" "$SOCK"
# transit still works after them (a worker that lost a batch would not show here; the counter above does)
expect_ping6 "hostA -> 2001:db8:b::1 (kernel GRE inner, IPv6) via teraplane's tunnel" $T-ha 2001:db8:b::1

section "On the wire: standard GRE (proto 47) both directions on the underlay"
CAP="$RUNDIR/u.pcap"; capture root ${T}u "proto 47" "$CAP"
_ping $T-ha "" 10.1.0.1 >/dev/null 2>&1
stop_capture
pcap_has "GRE between the two underlay endpoints" "$CAP" "192\.168\.100\.[12] > 192\.168\.100\.[12]: GRE"
pcap_has "the inner host addresses are carried"   "$CAP" "10\.0\.0\.10|10\.1\.0\.1"

section "A short TCP session survives the interop path"
http_server $T-l 10.1.0.1 80 "kernel-gre"
expect_http "hostA -> 10.1.0.1:80 over the interop tunnel" $T-ha "http://10.1.0.1/"

section "show tunnels"
expect_show "teraplane show tunnels lists gre0" "$SOCK" "gre0" -- show tunnels
panics_zero "at the end" "$SOCK"

finish
