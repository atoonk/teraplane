#!/usr/bin/env bash
# 482 - a next-table loop between tables.
#
# A leak says "look this destination up in that table". Two tables that each
# say it about the other, for the same prefix, have no answer. The dataplane
# bounds the chase and a unit test covers that one function; nothing covered
# the router around it: that such a config boots and commits, that every
# packet into the loop is dropped once and counted once, that the commands
# which walk routes (show route, show routes, show rib) return, that a more
# specific route inside the looping prefix still wins, and that a commit can
# break the loop and make it again.
#
#   hostA 10.0.0.10 - a [main]
#                       [red]  r - hostR 10.2.0.2 (owns 198.18.1.10, 198.18.5.10)
#                       [blue] (no interface: only a leg of the three-table loop)
source "$(dirname "$0")/../lib/common.sh"
T=e482
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-a; nsadd $T-r
vlink ${T}a $T-a eth0; vlink ${T}r $T-r eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-r ip addr add 10.2.0.2/24 dev eth0;  innns $T-r ip route add default via 10.2.0.1
innns $T-r ip addr add 198.18.1.10/32 dev eth0
innns $T-r ip addr add 198.18.5.10/32 dev eth0

# conf <file> <red's route for 198.18.0.0/16>
conf() {
	cat >"$1" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}r { driver afpacket; table red; address 10.2.0.1/24; }
}
routing {
    table main {
        route 198.18.0.0/16 { next-table red; }
        route 198.19.0.0/16 { next-table red; }
        route 10.2.0.0/24   { next-table red; }
    }
    table red {
        $2
        route 198.18.5.0/24 { next-hop 10.2.0.2; }
        route 198.19.0.0/16 { next-table blue; }
        route 10.0.0.0/24   { next-table main; }
    }
    table blue {
        route 198.19.0.0/16 { next-table main; }
    }
}
EOF
}
LOOP="route 198.18.0.0/16 { next-table main; }"
OPEN="route 198.18.0.0/16 { next-hop 10.2.0.2; }"
conf "$RUNDIR/loop.conf" "$LOOP"
conf "$RUNDIR/open.conf" "$OPEN"
# The loop's own counter, not the sum of every drop: the hosts' multicast and
# ARP move other counters while the lab runs.
drops() { rc "$SOCK" show counters 2>/dev/null | awk '$1=="drop" && $2=="no-route" {v+=$3} END{print v+0}'; }
dropline() { rc "$SOCK" show counters 2>/dev/null | awk '$1=="drop" && $3>0 {printf "%s=%s ", $2, $3}'; }
returns() { # <desc> <command...>: the command answers within 5 s
	local d="$1"; shift
	if timeout 5 "$TERACTL" -socket "$SOCK" "$@" >"$RUNDIR/ret.out" 2>&1; then pass "$d returns ($(sed 's/\x1b\[[0-9;]*m//g' "$RUNDIR/ret.out" | grep -m1 -E "198\.1[89]\.|next-table|no route|miss" | tr -s ' ' | cut -c1-110))"
	else local r=$?; [ "$r" -eq 124 ] && fail "$d hangs (no answer in 5 s)" || fail "$d fails rc=$r: $(head -2 "$RUNDIR/ret.out" | tr '\n' ' ')"; fi
}
# looped <when> <address>: packets into the loop are dropped once each.
looped() {
	local when="$1" ip="$2" d0 d1
	d0=$(drops)
	expect_fail "$when: $ip does not answer" innns $T-a ping -c3 -i0.2 -W1 "$ip"
	d1=$(drops)
	if [ $((d1 - d0)) -ge 3 ] && [ $((d1 - d0)) -le 8 ]; then pass "$when: the 3 packets are dropped and counted as no-route ($((d1 - d0)): $(dropline))"
	else fail "$when: 3 packets into the loop moved no-route by $((d1 - d0)) ($(dropline))"; fi
}

section "A config with a two-table and a three-table loop boots"
# Booted from a copy: a commit rewrites the file the daemon was started with,
# and loop.conf has to still hold the loop when it is loaded again below.
cp "$RUNDIR/loop.conf" "$RUNDIR/boot.conf"
start_teraplane "$RUNDIR/boot.conf" "$SOCK" || { fail "teraplane does not start with a next-table loop in its config"; finish; exit 1; }
pass "the daemon is up"
expect_ping "hostR reaches hostA (each table leaks the other's subnet: the tables are stitched)" $T-r 10.0.0.10

section "Packets into a loop are dropped, once each, and counted"
looped "two-table loop" 198.18.1.10
looped "three-table loop" 198.19.1.10
d0=$(drops)
innns $T-a ping -f -c 2000 -W1 198.18.1.10 >/dev/null 2>&1
d1=$(drops)
if [ $((d1 - d0)) -ge 1900 ] && [ $((d1 - d0)) -le 2100 ]; then pass "a 2000-packet flood into the loop is $((d1 - d0)) no-route drops"
else fail "a 2000-packet flood into the loop moved no-route by $((d1 - d0))"; fi
expect_ping "the router still forwards beside it" $T-r 10.0.0.10

section "A more specific route inside the looping prefix wins"
expect_ping "198.18.5.10 (red has a /24 for it) answers through the leak" $T-a 198.18.5.10

section "The commands that walk routes return"
returns "show route 198.18.1.10" show route 198.18.1.10
returns "show route 198.19.1.10" show route 198.19.1.10
returns "show route 198.18.1.10 -table red" show route 198.18.1.10 -table red
returns "show routes" show routes
returns "show rib" show rib
returns "status" status
if timeout 5 "$TERACTL" -socket "$SOCK" status 2>&1 | grep -qi "DEGRADED"; then info "status mentions the loop: $(timeout 5 "$TERACTL" -socket "$SOCK" status 2>&1 | grep -i degraded | head -2 | tr '\n' ' ')"; fi

section "A commit breaks the loop, and a commit makes it again"
rc "$SOCK" config load "$RUNDIR/open.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "break the loop" 2>&1) && pass "commit: red now has a next hop for the prefix" || fail "commit: $out"
expect_ping "198.18.1.10 answers (main leaks to red, red forwards)" $T-a 198.18.1.10
looped "the three-table loop, untouched by that commit," 198.19.1.10
rc "$SOCK" config load "$RUNDIR/loop.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "make the loop" 2>&1) && pass "commit: the loop is back" || fail "commit: $out"
looped "the loop made by a commit" 198.18.1.10
expect_ping "198.18.5.10 still answers" $T-a 198.18.5.10
returns "show route 198.18.1.10 (after the commits)" show route 198.18.1.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
