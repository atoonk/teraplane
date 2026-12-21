#!/usr/bin/env bash
# 568 - A port's next hops are resolved while its link waits out the up hold,
# so the routes that come back with it forward from their first packet.
#
#   [client 10.9.0.2 2001:db8:9::2] -- e568c
#        Teraplane  e568a 10.0.0.1/24 2001:db8::1/64   -- eth0 [peer p: 10.0.0.2 2001:db8::2
#                   e568b 10.0.1.1/24 2001:db8:1::1/64 -- eth1          10.0.1.2 2001:db8:1::2]
#
#   203.0.113.0/24    { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }  floating: A, then B
#   2001:db8:100::/48 the same in IPv6
#   198.18.5.0/24     { next-hop 10.0.0.2; }                                 A only
#   2001:db8:105::/48 { next-hop 2001:db8::2; }                              A only, IPv6
#
# Every port is AF_XDP with two queues, so two workers. The peer sends its ARP
# replies and neighbor advertisements on A by its second queue: they reach
# worker 1, while the router's own questions are sent by worker 0.
# DRIVER=afpacket runs the same on AF_PACKET (one worker).
#
# A loses its link four times: the router's own port set down and up, and the
# peer's eth0 set down and up (a carrier flap); then both again with the
# first two ARP requests and the first two neighbor solicitations the peer is
# sent after the up dropped (lose_first). Pings every 10 ms run to the four
# destinations throughout. What is counted is what is lost AFTER the routes
# are back: the A-only routes once they are in the FIB again, the floating
# ones once they are back on A. A loss there is a next hop that was not
# resolved when routing was allowed to use it again.
#
# The router forgets what it learned on A when the link is lost (the peer
# behind it may be another station), and asks again while the link waits out
# its up hold (1 s), at once and at 100 ms and 300 ms for what is unanswered:
# the answers are in before the routes are. Without that the first packet
# routed after the hold is the one that asks, and with its question lost
# nothing asks again for a second: about 95 pings lost in each family in the
# last two cases with one question dropped (measured on 954f530), none in the
# first two.
source "$(dirname "$0")/../lib/common.sh"
T=e568
SOCK="$RUNDIR/$T.sock"
DRIVER=${DRIVER:-afxdp}
Q=2
QOPT="queues $Q;"
[ "$DRIVER" = afpacket ] && QOPT="" # one receive socket: one worker
LINK_BOUND_S=${LINK_BOUND_S:-5}
MAX_LOST=${MAX_LOST:-2}
LOSE=${LOSE:-2} # questions dropped after the up (lose_first)
F4=203.0.113.0/24 F6=2001:db8:100::/48 S4=198.18.5.0/24 S6=2001:db8:105::/48
IN4=203.0.113.1 IN6=2001:db8:100::1 SO4=198.18.5.1 SO6=2001:db8:105::1
HERE="$(cd "$(dirname "$0")" && pwd)"

section "Topology"
nsadd $T-c; nsadd $T-p
# mqlink <root-if> <ns> <ns-if>: a veth with Q queues each way
mqlink() {
	ip link del "$1" 2>/dev/null
	ip link add "$1" numrxqueues $Q numtxqueues $Q type veth peer name "$3" netns "$2" numrxqueues $Q numtxqueues $Q
	_LINK+=("$1")
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
	innns "$2" ethtool -K "$3" tx off rx off >/dev/null 2>&1
	ip link set "$1" up; innns "$2" ip link set "$3" up
}
mqlink ${T}c $T-c eth0; mqlink ${T}a $T-p eth0; mqlink ${T}b $T-p eth1
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip -6 addr add 2001:db8:9::2/64 dev eth0 nodad
innns $T-c ip route add default via 10.9.0.1
innns $T-c ip -6 route add default via 2001:db8:9::1
innns $T-p sysctl -qw net.ipv6.conf.eth0.keep_addr_on_down=1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
innns $T-p ip -6 addr add 2001:db8::2/64 dev eth0 nodad
innns $T-p ip -6 addr add 2001:db8:1::2/64 dev eth1 nodad
for a in $IN4 $SO4; do innns $T-p ip addr add $a/32 dev lo; done
for a in $IN6 $SO6; do innns $T-p ip -6 addr add $a/128 dev lo; done
# Answers leave by eth1 whichever link a ping came in on: the router's
# forwarding toward A is what is measured, not the way back.
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1
innns $T-p ip -6 route add 2001:db8:9::/64 via 2001:db8:1::1
innns $T-p ip link add mir type dummy; innns $T-p ip link set mir up # lose_first
# The peer's ARP and neighbor advertisements on eth0 leave by its second
# queue, and reach the router's queue 1: worker 1.
innns $T-p tc qdisc add dev eth0 root handle 1: multiq
innns $T-p tc filter add dev eth0 parent 1: protocol arp matchall action skbedit queue_mapping 1
innns $T-p tc filter add dev eth0 parent 1: protocol ipv6 u32 match ip6 protocol 58 0xff match u8 136 0xff at 40 action skbedit queue_mapping 1
# and so do the router's: counted on the peer, by the tc filters below
for d in eth0; do
	innns $T-p tc qdisc add dev $d ingress
	innns $T-p tc filter add dev $d ingress protocol arp matchall action ok
	innns $T-p tc filter add dev $d ingress protocol ipv6 u32 match ip6 protocol 58 0xff match u8 135 0xff at 40 action ok
done
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}c { driver $DRIVER; $QOPT address 10.9.0.1/24; address 2001:db8:9::1/64; }
    ${T}a { driver $DRIVER; $QOPT address 10.0.0.1/24; address 2001:db8::1/64; }
    ${T}b { driver $DRIVER; $QOPT address 10.0.1.1/24; address 2001:db8:1::1/64; }
}
routing {
    table main {
        route $F4 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
        route $F6 { next-hop 2001:db8::2; next-hop 2001:db8:1::2 distance 30; }
        route $S4 { next-hop 10.0.0.2; }
        route $S6 { next-hop 2001:db8::2; }
    }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
nw=$(rc "$SOCK" show workers 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -cE '^ *[0-9]')
want=$Q; [ "$DRIVER" = afpacket ] && want=1
[ "${nw:-0}" -eq "$want" ] && pass "$want workers" || fail "want $want workers, show workers lists ${nw:-none}"

routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
now() { date +%s.%N; }

all_back() { # <what>
	expect_eventually "$1: $F4 via 10.0.0.2" $LINK_BOUND_S fib_via $F4 10.0.0.2
	expect_eventually "$1: $F6 via 2001:db8::2" $LINK_BOUND_S fib_via $F6 2001:db8::2
	expect_eventually "$1: $S4 via 10.0.0.2" $LINK_BOUND_S fib_via $S4 10.0.0.2
	expect_eventually "$1: $S6 via 2001:db8::2" $LINK_BOUND_S fib_via $S6 2001:db8::2
}
# warm: every destination answers, so the neighbors are resolved before a flap
warm() {
	local d ok
	for d in $IN4 $SO4 $IN6 $SO6; do
		ok=0
		for _ in 1 2 3 4 5; do innns $T-c ping -c1 -W1 "$d" >/dev/null 2>&1 && { ok=1; break; }; done
		[ $ok = 1 ] && pass "$1: $d answers" || fail "$1: $d does not answer"
	done
}

# flap <what> <down-cmd...> -- <up-cmd...>
# Pings run through the flap. After the up, the FIB is polled for when each
# route is back (the A-only ones in the FIB, the floating ones on A); the
# answers to the pings sent after that are what is counted.
flap() {
	local what=$1; shift
	local down=() up=()
	while [ "$1" != -- ]; do down+=("$1"); shift; done; shift
	up=("$@")
	local log="$RUNDIR/ping.$RANDOM" t o tS4="" tS6="" tF4="" tF6=""
	innns $T-c python3 "$HERE/pinger.py" "$log" 9 10 $SO4 $SO6 $IN4 $IN6 &
	local pp=$!
	sleep 1
	"${down[@]}"
	expect_eventually "$what: $S4 left the FIB" $LINK_BOUND_S fib_lacks $S4
	expect_eventually "$what: $S6 left the FIB" $LINK_BOUND_S fib_lacks $S6
	expect_eventually "$what: $F4 moved to 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
	sleep 0.5
	[ -n "${ARM:-}" ] && $ARM
	"${up[@]}"
	local tup; tup=$(now)
	for _ in $(seq 1 400); do
		o=$(routes); t=$(now)
		[ -z "$tS4" ] && grep -qE "^${S4//./\\.} +10\.0\.0\.2 " <<<"$o" && tS4=$t
		[ -z "$tS6" ] && grep -qE "^${S6} +2001:db8::2 " <<<"$o" && tS6=$t
		[ -z "$tF4" ] && grep -qE "^${F4//./\\.} +10\.0\.0\.2 " <<<"$o" && tF4=$t
		[ -z "$tF6" ] && grep -qE "^${F6} +2001:db8::2 " <<<"$o" && tF6=$t
		[ -n "$tS4" ] && [ -n "$tS6" ] && [ -n "$tF4" ] && [ -n "$tF6" ] && break
		sleep 0.01
	done
	wait $pp
	local d tb n lost
	for d in "$SO4:$tS4:A-only v4" "$SO6:$tS6:A-only v6" "$IN4:$tF4:floating v4 handback" "$IN6:$tF6:floating v6 handback"; do
		IFS=: read -r -a parts <<<"$d"
		# the address may hold colons: the last two fields are the time and the label
		local lbl=${parts[-1]} tb=${parts[-2]} dst
		dst=$(IFS=:; echo "${parts[*]:0:${#parts[@]}-2}")
		if [ -z "$tb" ]; then fail "$what, $lbl: never back in the FIB"; continue; fi
		read -r n lost first last < <(awk -v d="$dst" -v t="$tb" '$1 == d && $3 >= t { n++; if (!$4) { l++; if (!f) f = $3; z = $3 } } END { printf "%d %d %s %s\n", n, l, (f ? f - t : "-"), (z ? z - t : "-") }' "$log")
		info "$what, $lbl: back $(awk -v a="$tb" -v b="$tup" 'BEGIN { printf "%.3f", a - b }') s after the up; $lost of $n pings lost after (first ${first}s, last ${last}s)"
		[ "$n" -ge 50 ] || { fail "$what, $lbl: only $n pings sent after it was back"; continue; }
		[ "$lost" -le "$MAX_LOST" ] && pass "$what, $lbl: $lost lost after it was back (at most $MAX_LOST)" ||
			fail "$what, $lbl: $lost lost after it was back, want at most $MAX_LOST"
	done
}

section "all up"
all_back "up"
warm "up"

section "the router's own port A set down and up"
flap "admin" ip link set ${T}a down -- ip link set ${T}a up
all_back "after admin"
warm "after admin"

section "the peer's eth0 set down and up: a carrier flap"
flap "carrier" innns $T-p ip link set eth0 down -- innns $T-p ip link set eth0 up
all_back "after carrier"

# lose_first: the peer drops the first LOSE ARP requests and the first LOSE
# neighbor solicitations it is sent from here on, and takes every one after. A link that reads up before it carries anything, or a
# first transmit lost on a socket that has just come back, looks like this
# from the router. The dropped frame is mirrored to a dummy device, which
# stays up when eth0 goes down (a capture on eth0 would end there); a
# capture on the dummy counts them and lifts the drop. Two, so that the case
# also needs the second question the router asks in the hold, and not only
# the first and then the one the first packet routed asks.
lose_first() {
	local x pref proto filter
	for x in "1 arp arp and arp[6:2] = 1" "2 ipv6 icmp6 and ip6[40] = 135"; do
		read -r pref proto filter <<<"$x"
		if [ "$proto" = arp ]; then
			innns $T-p tc filter add dev eth0 ingress pref $pref protocol arp matchall \
				action mirred egress mirror dev mir pipe action drop
		else
			innns $T-p tc filter add dev eth0 ingress pref $pref protocol ipv6 u32 \
				match ip6 protocol 58 0xff match u8 135 0xff at 40 \
				action mirred egress mirror dev mir pipe action drop
		fi
		rm -f "$RUNDIR/lost.$proto"
		( innns $T-p timeout 20 tcpdump -i mir -c$LOSE -nn "$filter" >/dev/null 2>&1 && touch "$RUNDIR/lost.$proto"
		  innns $T-p tc filter del dev eth0 ingress pref $pref ) &
	done
	sleep 0.5 # the captures are listening
}

# lost_one <what>: the lab dropped LOSE questions of each family, so the loss
# counted above is with the first one lost and not a pass for want of it
lost_one() {
	[ -f "$RUNDIR/lost.arp" ] && pass "$1: the first $LOSE ARP requests were dropped" || fail "$1: fewer than $LOSE ARP requests were dropped: the case did not run"
	[ -f "$RUNDIR/lost.ipv6" ] && pass "$1: the first $LOSE solicitations were dropped" || fail "$1: fewer than $LOSE solicitations were dropped: the case did not run"
}

section "the router's own port A set down and up, the first solicitations lost"
ARM=lose_first flap "admin, first lost" ip link set ${T}a down -- ip link set ${T}a up
all_back "after admin, first lost"
lost_one "admin"

section "a carrier flap, the first solicitations lost"
ARM=lose_first flap "carrier, first lost" innns $T-p ip link set eth0 down -- innns $T-p ip link set eth0 up
all_back "after carrier, first lost"
lost_one "carrier"

section "the answers came in on worker 1"
# The peer's queue-1 filters on eth0 moved its ARP replies and advertisements:
# with two queues they reach the router's queue 1, which worker 1 reads.
if [ "$DRIVER" = afxdp ]; then
	steered() { innns $T-p tc -s filter show dev eth0 parent 1: | awk -v p="protocol $1 " 'index($0, p) { f = 1 } f && /Sent/ { print $2; exit }' | grep . || echo 0; }
	a=$(steered arp) n=$(steered ipv6)
	[ "$a" -gt 0 ] && pass "ARP replies sent by the peer's queue 1 ($a)" || fail "no ARP reply went by the peer's queue 1"
	[ "$n" -gt 0 ] && pass "advertisements sent by the peer's queue 1 ($n)" || fail "no advertisement went by the peer's queue 1"
fi

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
