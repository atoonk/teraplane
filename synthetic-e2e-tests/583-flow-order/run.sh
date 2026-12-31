#!/usr/bin/env bash
# 583 - The packets of a flow keep their order, also while the router sends to several ports at once.
#
# One host sends to four others at the same time, so that a batch in the router has packets for all of the
# exits: a plain port, a VLAN, a bond and a NAT outside port. The router puts such a batch together by port.
# UDP goes in bursts of small packets, some 400000 a second, so that a batch has several of a flow.
# UDP: iperf3 counts what arrives out of order, but only the receiving side knows it. TCP: the kernel of the
# sender counts segments that changed places (TCPSACKReorder); a lost one does not count there.
# With a bond every packet goes the way of those that have to be looked at once more. So AF_PACKET runs a second time
# without one, with a plain port in its place: then a group of packets goes to its port directly.
# At the end the packets are put out of order on purpose, and the same checks have to notice.
#
#   src ─ e583s  teraplane  e583p ─ p
#                           e583v.7 ─ v
#                           bond0 (e583m0, e583m1) ─ bridge ─ b
#                           e583w (nat outside) ─ w
source "$(dirname "$0")/../lib/common.sh"
T=e583
SOCK="$RUNDIR/$T.sock"
BR=${T}br
command -v iperf3 >/dev/null 2>&1 || { echo "SKIP: iperf3 not installed"; exit "$E2E_SKIP"; }

section "Topology"
for h in s p v b w; do nsadd $T-$h; vlink $T$h $T-$h eth0; done
# A veth would leave the tag beside the packet, where AF_XDP does not see it (432).
innns $T-v ethtool -K eth0 txvlan off >/dev/null 2>&1
innns $T-v ip link add link eth0 name eth0.7 type vlan id 7; innns $T-v ip link set eth0.7 up
ip link add $BR type bridge stp_state 0 forward_delay 0; _LINK+=("$BR"); ip link set $BR up
for m in ${T}m0 ${T}m1; do
	ip link add "$m" type veth peer name "${m}b"; _LINK+=("$m")
	ip link set "${m}b" master $BR up; ip link set "$m" up
	ethtool -K "$m" tx off rx off >/dev/null 2>&1; ethtool -K "${m}b" tx off rx off >/dev/null 2>&1
done
ip link set ${T}b master $BR
n=0
for h in s p v b w; do
	n=$((n + 1)); dev=eth0; [ $h = v ] && dev=eth0.7
	innns $T-$h ip addr add 10.83.$n.2/24 dev $dev; innns $T-$h ip addr add fd83:$n::2/64 dev $dev nodad
	[ $h = w ] || innns $T-$h ip route add default via 10.83.$n.1
	innns $T-$h ip -6 route add default via fd83:$n::1
done

# The traffic to w has a source of its own: the masquerade rule is for that one.
innns $T-s ip addr add 10.83.1.3/24 dev eth0

# A veth queues a packet on the CPU that sends it. TCP sends from more than one: from iperf3's, and from the one
# where an ACK came in. So a segment can overtake another before the router has seen either, and behind the router
# the same happens when its worker moves. With receive steering a flow is always queued on the same CPU, and what
# is out of order is the router's doing.
cpus=$(awk '/^Cpus_allowed:/{print $2}' /proc/self/status)
for q in /sys/class/net/$T*/queues/rx-*/rps_cpus; do echo "$cpus" >"$q" || { fail "no receive steering: $q"; finish; exit 1; }; done
for h in s p v b w; do
	innns $T-$h sh -c "for q in /sys/class/net/eth0/queues/rx-*/rps_cpus; do echo $cpus >\$q || exit 1; done" || { fail "no receive steering in $h"; finish; exit 1; }
done

# And a sender that hears nothing for some ms sends its last segment again (tail loss probe). When the first one was
# only late, it counts that as a change of places, though both arrive in the order they were sent.
innns $T-s sysctl -qw net.ipv4.tcp_early_retrans=0

# the CPUs that a client can be put on
read -ra may < <(python3 -I -c "import os; print(*sorted(os.sched_getaffinity(0)))")

# servers <dir>: two iperf3 servers on each receiver (v4, v6), which write what they saw when the test ends
servers() {
	local h f
	SRV=()
	mkdir -p "$1"
	for h in p v b w; do for f in 4 6; do
		innns $T-$h timeout 40 iperf3 -s -1 -$f -p 520$f -J >"$1/$h$f.json" 2>/dev/null & SRV+=($!); _PIDS+=($!)
	done; done
	sleep 0.7
}
# load <dir> <iperf3 options>: src sends to all of them at once. Each client stays on one CPU: a sender that
# moves to another one can overtake itself on a veth, before the router has seen anything.
load() {
	local dir=$1 n=1 h f dst cpu=0 src pids=()
	shift
	servers "$dir"
	for h in p v b w; do
		n=$((n + 1))
		for f in 4 6; do
			dst=10.83.$n.2; [ $f = 6 ] && dst=fd83:$n::2
			src=(); [ $h$f = w4 ] && src=(-B 10.83.1.3)
			innns $T-s timeout 30 taskset -c "${may[cpu++ % ${#may[@]}]}" iperf3 -$f -c $dst -p 520$f "${src[@]}" -t 4 -P 4 "$@" >/dev/null 2>&1 & pids+=($!)
		done
	done
	wait "${pids[@]}" "${SRV[@]}" 2>/dev/null
}
# udp_seen <dir>: "<receivers with traffic> <packets> <out of order>", as the receivers count them
udp_seen() {
	python3 -I - "$1" <<'P'
import glob, json, sys
good = packets = old = 0
for name in glob.glob(sys.argv[1] + "/*.json"):
    try: streams = [s["udp"] for s in json.load(open(name))["end"]["streams"]]
    except Exception: continue
    got = [s["packets"] - s["lost_packets"] for s in streams]
    good += len(got) == 4 and min(got) > 1000
    packets += sum(got)
    old += sum(s["out_of_order"] for s in streams)
print(good, packets, old)
P
}
tcp_seen() { python3 -I -c '
import glob, json, sys
n = 0
for name in glob.glob(sys.argv[1] + "/*.json"):
    try: got = [s["receiver"]["bytes"] for s in json.load(open(name))["end"]["streams"]]
    except Exception: continue
    n += len(got) == 4 and min(got) > 1000000
print(n)' "$1"; }
swapped() { innns $T-s nstat -asz TcpExtTCPSACKReorder | awk '/SACKReorder/{print $2}'; }

for run in afpacket afpacket-nobond afxdp; do
	drv=${run%-nobond}
	opt=""; [ $drv = afxdp ] && opt="generic;"
	b="${T}m1 { driver $drv; $opt }
    ${T}m0 { driver $drv; $opt }
    bond0 { bond { member ${T}m0; member ${T}m1; } address 10.83.4.1/24; address fd83:4::1/64; }"
	[ $run = $drv ] || b="${T}m0 { driver $drv; $opt address 10.83.4.1/24; address fd83:4::1/64; }"
	ip link del ${T}v.7 2>/dev/null
	cat >"$RUNDIR/$run.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}s { driver $drv; $opt address 10.83.1.1/24; address fd83:1::1/64; nat inside; }
    ${T}p { driver $drv; $opt address 10.83.2.1/24; address fd83:2::1/64; }
    ${T}v { driver $drv; $opt vlan 7 { address 10.83.3.1/24; address fd83:3::1/64; } }
    $b
    ${T}w { driver $drv; $opt address 10.83.5.1/24; address fd83:5::1/64; nat outside; }
}
nat { masquerade lan { from 10.83.1.3/32; to 10.83.5.1; } }
routing { table main { } }
EOF
	section "$run: start"
	start_teraplane "$RUNDIR/$run.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
	n=1
	for h in p v b w; do
		n=$((n + 1)); from=10.83.1.2; [ $h = w ] && from=10.83.1.3
		expect_eventually "src reaches $h" 10 innns $T-s ping -c1 -W1 -I $from 10.83.$n.2
		expect_eventually "src reaches $h over IPv6" 10 innns $T-s ping -6 -c1 -W1 fd83:$n::2
	done

	section "$run: 32 UDP flows to four exits at once"
	load "$RUNDIR/$run-udp" -u -b 20M/32 -l 200
	read -r good packets old < <(udp_seen "$RUNDIR/$run-udp")
	[ "$good" = 8 ] && pass "every receiver got its flows ($packets packets)" || fail "only $good of 8 receivers got their flows"
	[ "$old" = 0 ] && pass "no packet out of order" || fail "$old of $packets packets out of order"

	section "$run: 32 TCP flows to four exits at once"
	before=$(swapped)
	load "$RUNDIR/$run-tcp" -b 15M
	got=$(tcp_seen "$RUNDIR/$run-tcp")
	[ "$got" = 8 ] && pass "every receiver got its flows" || fail "only $got of 8 receivers got their flows"
	now=$(swapped)
	[ "$now" = "$before" ] && pass "no segment changed places" || fail "the sender saw segments change places $((now - before)) times"

	if [ $run = afxdp ]; then
		section "the same checks notice packets that are out of order"
		innns $T-s tc qdisc add dev eth0 root netem delay 3ms reorder 90% limit 100000
		load "$RUNDIR/bad-udp" -u -b 20M/32 -l 200
		read -r good packets old < <(udp_seen "$RUNDIR/bad-udp")
		[ "$old" -gt 100 ] && pass "UDP: $old of $packets" || fail "UDP: only $old of $packets noticed"
		before=$(swapped)
		load "$RUNDIR/bad-tcp" -b 15M
		now=$(swapped)
		[ $((now - before)) -gt 10 ] && pass "TCP: $((now - before)) times" || fail "TCP: only $((now - before)) times"
	fi
	if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "no panics"; fi
	kill -TERM "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null
done
finish
