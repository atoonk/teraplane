#!/usr/bin/env bash
# 584 - A large packet that the router has to cut up keeps its place in its flow.
#
# Linux hands the router TCP packets of up to 64 KB, and small ones of the same flow between them. An exit that
# cannot take a large one gets it in segments. The segments have to leave where the large packet was: a small
# packet that came after it may not overtake them. That is so on each way out: routed over IPv4 and IPv6,
# through a GRE tunnel, and bridged. The kernel of the sender counts segments that changed places
# (TCPSACKReorder); a lost one does not count there.
# Each way has to show that the router did cut large packets. At the end segments are put out of order on
# purpose, and the same check has to notice.
#
#   s ─ e584s  teraplane  e584p ─ p   routed, IPv4 and IPv6
#                         e584g ─ g   GRE
#   l ─ e584l  (bridge)   e584b ─ b
source "$(dirname "$0")/../lib/common.sh"
T=e584
SOCK="$RUNDIR/$T.sock"
command -v iperf3 >/dev/null 2>&1 || { echo "SKIP: iperf3 not installed"; exit "$E2E_SKIP"; }

section "Topology"
for h in s p g l b; do nsadd $T-$h; vlink $T$h $T-$h eth0; done
# What comes in may be large, what goes out may not.
for h in s l; do ethtool -K $T$h tso on gso on tx on >/dev/null 2>&1; innns $T-$h ethtool -K eth0 tso on gso on tx on >/dev/null 2>&1; done
for h in p g b; do ethtool -K $T$h tso off gso off tx off >/dev/null 2>&1; innns $T-$h ethtool -K eth0 tx off rx off >/dev/null 2>&1; done
n=0
for h in s p g; do
	n=$((n + 1))
	innns $T-$h ip addr add 10.84.$n.2/24 dev eth0; innns $T-$h ip addr add fd84:$n::2/64 dev eth0 nodad
	innns $T-$h ip route add default via 10.84.$n.1; innns $T-$h ip -6 route add default via fd84:$n::1
done
innns $T-g ip tunnel add gre1 mode gre local 10.84.3.2 remote 10.84.3.1 ttl 64
innns $T-g ip addr add 10.84.9.2/24 dev gre1; innns $T-g ip link set gre1 up
innns $T-g ip route add 10.84.1.0/24 dev gre1
innns $T-l ip addr add 10.84.7.2/24 dev eth0; innns $T-b ip addr add 10.84.7.3/24 dev eth0

# A veth queues a packet on the CPU that sends it. TCP sends from more than one: from iperf3's, and from the one
# where an ACK came in. So a segment can overtake another before the router has seen either, and behind the router
# the same happens when its worker moves. With receive steering a flow is always queued on the same CPU, and what
# is out of order is the router's doing.
cpus=$(awk '/^Cpus_allowed:/{print $2}' /proc/self/status)
for q in /sys/class/net/$T*/queues/rx-*/rps_cpus; do echo "$cpus" >"$q" || { fail "no receive steering: $q"; finish; exit 1; }; done
for h in s p g l b; do
	innns $T-$h sh -c "for q in /sys/class/net/eth0/queues/rx-*/rps_cpus; do echo $cpus >\$q || exit 1; done" || { fail "no receive steering in $h"; finish; exit 1; }
done

# And a sender that hears nothing for some ms sends its last segment again (tail loss probe). When the first one was
# only late, it counts that as a change of places, though both arrive in the order they were sent.
for h in s l; do innns $T-$h sysctl -qw net.ipv4.tcp_early_retrans=0; done

swapped() { innns $T-$1 nstat -asz TcpExtTCPSACKReorder | awk '/SACKReorder/{print $2}'; }
cut_up() { rc "$SOCK" show counters 2>/dev/null | awk '/gso-segmented/{for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+$/) {print $i; exit}}'; }
# load <from> <to> <address>: 8 flows for 4 s, and the bytes that arrived
load() {
	local srv
	innns $T-$2 timeout 30 iperf3 -s -1 -p 5204 >/dev/null 2>&1 & srv=$!; _PIDS+=($srv)
	sleep 0.5
	innns $T-$1 timeout 20 iperf3 -c $3 -p 5204 -t 4 -P 8 -b 40M -J 2>/dev/null |
		python3 -I -c 'import json, sys
try: print(json.load(sys.stdin)["end"]["sum_received"]["bytes"])
except Exception: print(0)'
	wait $srv 2>/dev/null
}
# way <name> <from> <to> <address>
way() {
	local got large before=$(swapped $2) cut=$(cut_up)
	got=$(load $2 $3 $4)
	large=$(($(cut_up) - ${cut:-0}))
	before=$(($(swapped $2) - before))
	[ "$got" -gt 50000000 ] && [ $large -gt 1000 ] && pass "$1: $((got / 1000000)) MB arrived, $large large packets were cut up" ||
		fail "$1: $got bytes arrived, $large large packets were cut up"
	[ $before = 0 ] && pass "$1: no segment changed places" || fail "$1: the sender saw segments change places $before times"
}

for drv in afpacket afxdp; do
	opt=""; [ $drv = afxdp ] && opt="generic;"
	cat >"$RUNDIR/$drv.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}s { driver afpacket; address 10.84.1.1/24; address fd84:1::1/64; }
    ${T}p { driver $drv; $opt address 10.84.2.1/24; address fd84:2::1/64; }
    ${T}g { driver $drv; $opt address 10.84.3.1/24; }
    gre0 { tunnel { source 10.84.3.1; destination 10.84.3.2; } }
    ${T}l { driver afpacket; bridge-domain lan; }
    ${T}b { driver $drv; $opt bridge-domain lan; }
}
bridge-domains { lan { } }
routing { table main { route 10.84.9.0/24 { tunnel gre0; } } }
EOF
	section "exits on $drv"
	start_teraplane "$RUNDIR/$drv.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
	expect_eventually "s reaches p" 10 innns $T-s ping -c1 -W1 10.84.2.2
	expect_eventually "s reaches p over IPv6" 10 innns $T-s ping -6 -c1 -W1 fd84:2::2
	expect_eventually "s reaches g through the tunnel" 10 innns $T-s ping -c1 -W1 10.84.9.2
	expect_eventually "l reaches b over the bridge" 10 innns $T-l ping -c1 -W1 10.84.7.3
	way "routed" s p 10.84.2.2
	way "routed IPv6" s p fd84:2::2
	way "GRE" s g 10.84.9.2
	way "bridged" l b 10.84.7.3
	if [ $drv = afxdp ]; then
		section "the same check notices segments that are out of order"
		innns $T-s tc qdisc add dev eth0 root netem delay 3ms reorder 90% limit 100000
		before=$(swapped s)
		load s p 10.84.2.2 >/dev/null
		before=$(($(swapped s) - before))
		[ $before -gt 10 ] && pass "$before times" || fail "only $before times"
	fi
	if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "no panics"; fi
	kill -TERM "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
done
finish
