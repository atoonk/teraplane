#!/usr/bin/env bash
# 559 - Routes follow the link: a port that loses its carrier takes its connected
# subnet and the static routes through it out of the table, with no commit.
#
#   [client 10.9.0.2 2001:db8:9::2] -- e559c
#        Teraplane  e559a 10.0.0.1/24 2001:db8::1/64   -- eth0 [peer p: 10.0.0.2 2001:db8::2
#                   e559b 10.0.1.1/24 2001:db8:1::1/64 -- eth1          10.0.1.2 2001:db8:1::2]
#
#   203.0.113.0/24   { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }   floating: A, then B
#   2001:db8:100::/48 the same in IPv6
#   192.0.2.0/24     { next-hop 10.0.0.2; next-hop 10.0.1.2; }               ECMP over A and B
#   198.18.5.0/24    { next-hop 10.0.0.2; }                                  A only
#   0.0.0.0/0        { next-hop 10.0.1.2; }                                  a default, through B
#
# The peer's eth0 set down leaves e559a up for the kernel but without carrier.
# Within LINK_BOUND_S, and with no commit:
#   - the floating routes move to B, and every ping to them arrives on eth1;
#   - the ECMP route keeps B alone: no ping to it is sent into the dead port;
#   - 198.18.5.0/24 is withdrawn. Its next hop is on A's subnet, and A is down:
#     it does not come back resolved through the default route (which would
#     show it "via 10.0.1.2"). Packets to it then follow the default, as packets
#     to any prefix with no route of its own do;
#   - 10.0.0.0/24 and 2001:db8::/64 leave the table; the router's own 10.0.0.1
#     still answers the client;
# and the peer's eth0 up again brings all of it back.
source "$(dirname "$0")/../lib/common.sh"
T=e559
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-3}
F4=203.0.113.0/24 F6=2001:db8:100::/48 E4=192.0.2.0/24 S4=198.18.5.0/24
IN4=203.0.113.1 IN6=2001:db8:100::1 SO4=198.18.5.1

section "Topology"
nsadd $T-c; nsadd $T-p
vlink ${T}c $T-c eth0; vlink ${T}a $T-p eth0; vlink ${T}b $T-p eth1
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip -6 addr add 2001:db8:9::2/64 dev eth0 nodad
innns $T-c ip route add default via 10.9.0.1
innns $T-c ip -6 route add default via 2001:db8:9::1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
# The peer's eth0 goes down and comes back. Linux drops the global IPv6
# addresses of an interface that is set down unless told to keep them, and
# then 2001:db8::2 would answer no neighbor solicitation after the link is
# back: the lab would be testing that, not the router.
innns $T-p sysctl -qw net.ipv6.conf.eth0.keep_addr_on_down=1
innns $T-p ip -6 addr add 2001:db8::2/64 dev eth0 nodad
innns $T-p ip -6 addr add 2001:db8:1::2/64 dev eth1 nodad
innns $T-p ip addr add $IN4/32 dev lo; innns $T-p ip addr add $SO4/32 dev lo
innns $T-p ip -6 addr add $IN6/128 dev lo
for i in $(seq 1 16); do innns $T-p ip addr add 192.0.2.$i/32 dev lo; done
# Answers leave by eth1 whichever link a ping came in on: what is counted is
# the link Teraplane forwards on.
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1
innns $T-p ip -6 route add 2001:db8:9::/64 via 2001:db8:1::1
for d in eth0 eth1; do
	innns $T-p tc qdisc add dev $d ingress
	innns $T-p tc filter add dev $d ingress protocol ip u32 match ip protocol 1 0xff action ok
	innns $T-p tc filter add dev $d ingress protocol ipv6 u32 match ip6 protocol 58 0xff match u8 128 0xff at 40 action ok
done
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; address 2001:db8:9::1/64; }
    ${T}a { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; }
}
routing {
    table main {
        route $F4 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
        route $F6 { next-hop 2001:db8::2; next-hop 2001:db8:1::2 distance 30; }
        route $E4 { next-hop 10.0.0.2; next-hop 10.0.1.2; }
        route $S4 { next-hop 10.0.0.2; }
        route 0.0.0.0/0 { next-hop 10.0.1.2; }
    }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# routes: the FIB as `show routes` prints it; the lab stops if the command fails,
# so that "the prefix is absent" is never read off a failed query.
routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes >/dev/null && [ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
# fib_via <prefix> <next-hop>: the FIB holds the prefix through that next hop
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
# fib_has <prefix>: the FIB holds the prefix at all; fib_lacks: the query answered, and it does not
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
# fib_not_via <prefix> <next-hop>: the query answered, and the prefix is not through that next hop
fib_not_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
icmp_on() { innns $T-p tc -s filter show dev "$1" ingress | awk -v p="protocol $2 " 'index($0, p) { f = 1 } f && /Sent/ { print $4; exit }' | grep . || echo 0; }
# arrive <4|6> <eth0|eth1|both> <what> <dst...>: one ping to each dst; all of them
# are answered, and the requests came in on that link only (both: some on each)
arrive() {
	local fam=$1 on=$2 what=$3 p=ip b0 b1 a0 a1 ok=0 n=0 d; shift 3
	[ "$fam" = 6 ] && p=ipv6
	b0=$(icmp_on eth0 $p); b1=$(icmp_on eth1 $p)
	# up to three tries each: the first packet to a neighbor not yet resolved is
	# the one that starts the resolution
	for d in "$@"; do
		n=$((n + 1))
		for _ in 1 2 3; do innns $T-c ping -$fam -c1 -W1 "$d" >/dev/null 2>&1 && { ok=$((ok + 1)); break; }; done
	done
	a0=$(($(icmp_on eth0 $p) - b0)); a1=$(($(icmp_on eth1 $p) - b1))
	[ "$ok" -eq "$n" ] && pass "$what: $ok of $n pings answered" || fail "$what: $ok of $n pings answered"
	case "$on" in
	eth0) [ "$a0" -ge "$n" ] && [ "$a1" -eq 0 ] && pass "$what: all by eth0 ($a0; $a1 by eth1)" || fail "$what: $a0 by eth0, $a1 by eth1, want eth0 only" ;;
	eth1) [ "$a1" -ge "$n" ] && [ "$a0" -eq 0 ] && pass "$what: all by eth1 ($a1; $a0 by eth0)" || fail "$what: $a0 by eth0, $a1 by eth1, want eth1 only" ;;
	both) [ "$a0" -gt 0 ] && [ "$a1" -gt 0 ] && pass "$what: over both links ($a0 by eth0, $a1 by eth1)" || fail "$what: $a0 by eth0, $a1 by eth1, want some on each" ;;
	esac
}
ECMP_DSTS=$(for i in $(seq 1 16); do echo 192.0.2.$i; done)

all_up() { # <what>
	expect_eventually "$1: the FIB has $F4 via 10.0.0.2" $LINK_BOUND_S fib_via $F4 10.0.0.2
	expect_eventually "$1: the FIB has $F6 via 2001:db8::2" $LINK_BOUND_S fib_via $F6 2001:db8::2
	expect_eventually "$1: the FIB has $S4 via 10.0.0.2" $LINK_BOUND_S fib_via $S4 10.0.0.2
	expect_eventually "$1: the FIB has the connected 10.0.0.0/24" $LINK_BOUND_S fib_has 10.0.0.0/24
	expect_eventually "$1: the FIB has the connected 2001:db8::/64" $LINK_BOUND_S fib_has 2001:db8::/64
	arrive 4 eth0 "$1, floating v4" $IN4
	arrive 6 eth0 "$1, floating v6" $IN6
	arrive 4 eth0 "$1, the route through A only" $SO4
	arrive 4 both "$1, ECMP" $ECMP_DSTS
}

section "both links up"
all_up "up"

section "A loses its carrier (the peer's eth0 down): no commit"
innns $T-p ip link set eth0 down
expect_eventually "the floating $F4 moved to 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
expect_eventually "the floating $F6 moved to 2001:db8:1::2" $LINK_BOUND_S fib_via $F6 2001:db8:1::2
expect_eventually "the connected 10.0.0.0/24 left the table" $LINK_BOUND_S fib_lacks 10.0.0.0/24
expect_eventually "the connected 2001:db8::/64 left the table" $LINK_BOUND_S fib_lacks 2001:db8::/64
expect_eventually "$S4 (next hop on A) left the table" $LINK_BOUND_S fib_lacks $S4
fib_not_via $S4 10.0.1.2 && pass "$S4 is not resolved through the default route" || fail "$S4 came back resolved through the default route's next hop (or show routes did not answer)"
arrive 4 eth1 "down, floating v4" $IN4
arrive 6 eth1 "down, floating v6" $IN6
arrive 4 eth1 "down, ECMP keeps B alone" $ECMP_DSTS
arrive 4 eth1 "down, $SO4 follows the default" $SO4
expect_ping "down: the router's own 10.0.0.1 still answers the client" $T-c 10.0.0.1
expect_ping6 "down: the router's own 2001:db8::1 still answers the client" $T-c 2001:db8::1

section "A's carrier back: everything returns"
innns $T-p ip link set eth0 up
all_up "back"

section "sanity"
# The counters list panics only when there were some: "none" is read off an
# answer, never off a query that failed.
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
