#!/usr/bin/env bash
# 560 - A link that is down stays out of the table through a boot, commits, a
# commit that fails, a confirmed commit that runs out, and a port restart.
#
#   [client 10.9.0.2] -- e560c
#        Teraplane  e560a 10.0.0.1/24 (afpacket)      -- eth0 [peer p: 10.0.0.2
#                   e560b 10.0.1.1/24 (afxdp generic) -- eth1          10.0.1.2]
#   203.0.113.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }   floating: A, then B
#
# The peer's eth0 is DOWN before the daemon starts. What is checked after each
# step is the same three things: the connected 10.0.0.0/24 is not in the table,
# the floating route is through B (10.0.1.2), and a ping to it arrives on eth1:
#   1. the boot: the state once the daemon answers. (The start installs A's
#      connected route and the engine's first sync takes it out; that moment is
#      not what is checked here.)
#   2. a commit that has nothing to do with A (an mtu on B);
#   3. a commit that changes A's address (10.0.0.1 -> 10.0.0.5, same subnet);
#   4. a commit that fails in the apply (a geoip database that is not there)
#      after a step that touches A;
#   5. a confirmed commit left to run out (the rollback is a commit too);
#   6. a commit that restarts the ports: the first VLAN unit on B, an afxdp
#      port. The plan has to say it is a port restart before it is committed.
# Then the peer's eth0 comes up: A's subnet and the primary return.
source "$(dirname "$0")/../lib/common.sh"
T=e560
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-3}
F4=203.0.113.0/24 IN4=203.0.113.1

section "Topology (the peer's eth0 is down from the start)"
nsadd $T-c; nsadd $T-p
vlink ${T}c $T-c eth0; vlink ${T}a $T-p eth0; vlink ${T}b $T-p eth1
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
innns $T-p ip addr add $IN4/32 dev lo
# The peer's eth0 goes down and comes back: Linux drops the global IPv6
# addresses of an interface that is set down unless told to keep them. No check
# here is IPv6 yet; one that is added must test the router, not that.
innns $T-p sysctl -qw net.ipv6.conf.eth0.keep_addr_on_down=1
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1
for d in eth0 eth1; do
	innns $T-p tc qdisc add dev $d ingress
	innns $T-p tc filter add dev $d ingress protocol ip u32 match ip protocol 1 0xff action ok
done
innns $T-p ip link set eth0 down
mkconf() { # <A's address> <system extra> <B extra>
	cat <<EOC
system { hostname $T; $2 }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    ${T}a { driver afpacket; address $1/24; }
    ${T}b { driver afxdp; generic; address 10.0.1.1/24; $3 }
}
routing { table main { route $F4 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; } } }
EOC
}
mkconf 10.0.0.1 "" "" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
[ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
fib_via() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
icmp_on() { innns $T-p tc -s filter show dev "$1" ingress | awk -v p="protocol ip " 'index($0, p) { f = 1 } f && /Sent/ { print $4; exit }' | grep . || echo 0; }
# still_out <what>: A's subnet absent, the floating route through B, a ping to it in on eth1 only
still_out() {
	local b0 b1 a0 a1 ok=0
	expect_eventually "$1: the connected 10.0.0.0/24 is not in the table" $LINK_BOUND_S fib_lacks 10.0.0.0/24
	expect_eventually "$1: $F4 is through 10.0.1.2" $LINK_BOUND_S fib_via $F4 10.0.1.2
	b0=$(icmp_on eth0); b1=$(icmp_on eth1)
	for _ in 1 2 3; do innns $T-c ping -c1 -W1 $IN4 >/dev/null 2>&1 && { ok=1; break; }; done
	a0=$(($(icmp_on eth0) - b0)); a1=$(($(icmp_on eth1) - b1))
	[ "$ok" = 1 ] && [ "$a1" -gt 0 ] && [ "$a0" -eq 0 ] && pass "$1: $IN4 answers, by eth1 only ($a1)" || fail "$1: answered=$ok, $a0 by eth0, $a1 by eth1"
}
commit_ok() { local o; if o=$(rc "$SOCK" commit "${@:2}" 2>&1); then pass "$1"; else fail "$1: $(echo "$o" | head -2 | tr '\n' ' ')"; fi; }

section "1. the boot, with A's link down"
still_out "boot"

section "2. a commit that has nothing to do with A"
expect_ok "set an mtu on B" rc "$SOCK" set interfaces ${T}b mtu 1400
commit_ok "committed"
still_out "unrelated commit"

section "3. a commit that changes A's address"
mkconf 10.0.0.5 "" "mtu 1400;" >"$RUNDIR/c3.conf"
expect_ok "loaded the candidate" rc "$SOCK" config load "$RUNDIR/c3.conf"
commit_ok "committed"
still_out "address change on A"

section "4. a commit that touches A and then fails in the apply"
mkconf 10.0.0.9 "geoip { country-database /nonexistent/e560.mmdb; }" "mtu 1400;" >"$RUNDIR/c4.conf"
expect_ok "loaded the candidate" rc "$SOCK" config load "$RUNDIR/c4.conf"
if o=$(rc "$SOCK" commit 2>&1); then fail "the commit with a missing geoip database succeeded"
elif echo "$o" | grep -q "apply system geoip"; then pass "the commit failed in the apply, at the geoip step"
else fail "the commit failed, but not at the geoip step: $(echo "$o" | tail -1 | cut -c1-90)"; fi
rc "$SOCK" discard >/dev/null 2>&1
still_out "failed commit, undone"

section "5. a confirmed commit left to run out"
expect_ok "set another mtu on B" rc "$SOCK" set interfaces ${T}b mtu 1420
commit_ok "commit -confirm 3s" -confirm 3s
conf_has() { rc "$SOCK" show config 2>/dev/null | grep -q "$1"; }
expect_eventually "the confirm ran out and the mtu is back" 15 conf_has "mtu 1400;"
still_out "confirm rollback"

section "6. a commit that restarts the ports"
expect_ok "a first VLAN unit on B" rc "$SOCK" set interfaces ${T}b vlan 77 address 198.18.77.1/24
if d=$(rc "$SOCK" show diff 2>&1) && grep -qi "port restart" <<<"$d"; then pass "the plan names a port restart"
else fail "the plan names no port restart: $(echo "$d" | tail -3 | tr '\n' ' ' | cut -c1-160)"; fi
commit_ok "committed"
still_out "port restart"

section "A's carrier comes up: its subnet and the primary return"
innns $T-p ip link set eth0 up
expect_eventually "the connected 10.0.0.0/24 is back" $LINK_BOUND_S fib_has 10.0.0.0/24
expect_eventually "$F4 is back through 10.0.0.2" $LINK_BOUND_S fib_via $F4 10.0.0.2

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
