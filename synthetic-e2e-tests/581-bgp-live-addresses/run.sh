#!/usr/bin/env bash
# 581 - BGP on addresses that come, move and go while the daemon runs.
#
#   P1 FRR  65010 10.0.0.10 --veth-- e581a 10.0.0.1  (Teraplane 65001)
#   P2 BIRD 65020 10.0.1.10 --veth-- e581b 10.0.1.1  added live
#           65020 2001:db8:1::10                     2001:db8:1::1, added live
#   P3 BIRD 65030 10.0.3.10 --veth-- e581d 10.0.3.1  table blue, added live
#   client        10.0.2.10 --veth-- e581k 10.0.2.1
#
# P1 is up from the start, and the client pings a host behind it from the first
# step to the last. The daemon is never restarted. Every neighbor accepts one
# address of Teraplane and no other, so a session from a wrong source is no
# session. In turn:
#   - e581b and P2 are added (the ports restart): the session comes up when
#     only Teraplane can dial (P2 passive), and when only P2 can (it listens on
#     another port), and packets reach the host behind P2;
#   - an address and a neighbor in table blue, and an IPv6 address and neighbor,
#     both without a port restart;
#   - a second address on e581b, and P2 told to use it: that is the source of
#     the connection on the wire, and the old address accepts none;
#   - e581d renumbered with the bgp block as it was: P3's route leaves at once,
#     the old address accepts nothing, and P3 comes up on the new one;
#   - a commit whose port restart fails: every session stays or comes back, and
#     the listeners are those of before;
#   - the address P2 accepts taken away and put back: P2 is back from it,
#     though the interface has another one listed first, which a restart would
#     choose; the commit warns of that;
#   - P2 changed to accept only that other address, with nothing done on
#     Teraplane: the session is tried from both in turn, and comes up;
#   - P2 removed, added with `commit -confirm`, and rolled back by the timer.
# To the end, the session with P1 is the one from the start.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-480}
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
[ -x /usr/lib/frr/bgpd ] && id frr >/dev/null 2>&1 || { echo "SKIP: FRR not installed (apt install frr)"; exit $E2E_SKIP; }
frr_own_instance bgpd
T=e581
SOCK="$RUNDIR/$T.sock"
FR=/run/frr-$T
UP_S=${UP_S:-30}      # a session comes up
TURN_S=${TURN_S:-120} # and from the other of two sources, whose turn comes after a minute or a little more
GONE_S=${GONE_S:-3}   # a route is withdrawn; the hold time is 90 s and more

section "Topology"
for n in 1:a:10.0.0 2:b:10.0.1 3:d:10.0.3 c:k:10.0.2; do
	IFS=: read -r ns port net <<<"$n"
	nsadd $T-$ns; vlink $T$port $T-$ns eth0
	innns $T-$ns ip addr add $net.10/24 dev eth0
	innns $T-$ns ip route add default via $net.1
done
innns $T-1 ip addr add 198.51.100.10/32 dev lo
innns $T-2 ip addr add 203.0.113.10/32 dev lo
innns $T-2 ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad
rm -rf $FR; mkdir -p $FR
cat >$FR/bgpd.conf <<CONF
router bgp 65010
 bgp router-id 10.0.0.10
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor 10.0.0.1 remote-as 65001
 address-family ipv4 unicast
  network 198.51.100.0/24
 exit-address-family
CONF
: >$FR/zebra.conf
chown -R frr:frr $FR
for d in zebra bgpd; do
	innns $T-1 /usr/lib/frr/$d -f $FR/$d.conf -i $FR/$d.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 >"$RUNDIR/$d.log" 2>&1 & _PIDS+=($!)
	wait_for 10 test -S $FR/$d.vty
done

# bird <ns> <as> <teraplane's address, v4> <its v6 or -> <how>: (re)starts the
# BIRD of ns. how: passive (it never dials) or elsewhere (it listens on port
# 1179, where nobody dials it), or either.
declare -A BIRD=()
bird_run() {
	local ns="$1" as="$2" at="$3" at6="$4" how="$5" me prefix opt="" port=""
	me=$(innns $T-$ns ip -4 -o addr show dev eth0 | awk '{split($4,a,"/"); print a[1]; exit}')
	[ "$ns" = 2 ] && prefix=203.0.113.0/24 || prefix=192.0.2.0/24
	[ "$how" = passive ] && opt="passive on;"
	[ "$how" = elsewhere ] && port="port 1179"
	if [ -n "${BIRD[$ns]:-}" ]; then
		innns $T-$ns birdc -s "$RUNDIR/bird$ns.ctl" down >/dev/null 2>&1
		wait_for 10 bird_gone "${BIRD[$ns]}"
	fi
	{
		echo "router id $me; protocol device { }"
		echo "protocol static s4 { ipv4; route $prefix blackhole; }"
		echo "protocol bgp teraplane { local $me $port as $as; neighbor $at as 65001; hold time 90; connect delay time 1; connect retry time 2; error wait time 1, 2; $opt ipv4 { import all; export where proto = \"s4\"; }; }"
		[ "$at6" = - ] || {
			echo "protocol static s6 { ipv6; route 2001:db8:cafe::/48 blackhole; }"
			echo "protocol bgp teraplane6 { local 2001:db8:1::10 as $as; neighbor $at6 as 65001; hold time 90; connect delay time 1; connect retry time 2; ipv6 { import all; export where proto = \"s6\"; }; }"
		}
	} >"$RUNDIR/bird$ns.conf"
	innns $T-$ns bird -f -c "$RUNDIR/bird$ns.conf" -s "$RUNDIR/bird$ns.ctl" -P "$RUNDIR/bird$ns.pid" >>"$RUNDIR/bird$ns.log" 2>&1 & BIRD[$ns]=$!
	_PIDS+=($!)
}
bird_gone() { ! kill -0 "$1" 2>/dev/null; }

plain() { sed 's/\x1b\[[0-9;]*m//g'; }
session() { rc "$SOCK" show bgp 2>/dev/null | plain | awk -v n="$1" '$1 == n' | grep -oE 'ESTABLISHED|IDLE.*|ACTIVE|CONNECT|OPENSENT|OPENCONFIRM' | head -1; }
up() { [ "$(session "$1")" = ESTABLISHED ]; }
down() { local s; s=$(session "$1"); [ -n "$s" ] && [ "$s" != ESTABLISHED ]; }
# has/lacks <prefix> [table]: the BGP route is in, or not in, the table's RIB.
# An answer without the router's connected networks is no answer.
rib() { rc "$SOCK" show rib -table "$1" 2>/dev/null | plain; }
has() { rib "${2:-main}" | grep -E "^$1[[:space:]].*bgp" >/dev/null; }
lacks() { local o; o=$(rib "${2:-main}"); grep -q "connected" <<<"$o" && ! grep -qE "^$1[[:space:]].*bgp" <<<"$o"; }
# The sessions P1 has had since it started.
p1_count() { vtysh --vty_socket $FR -c "show bgp neighbors 10.0.0.1 json" 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["10.0.0.1"].get("connectionsEstablished"))' 2>/dev/null; }
p1_same() {
	local n; n=$(p1_count)
	up 10.0.0.10 && [ "$n" = 1 ] && pass "$1: the session with P1 is the one from the start" ||
		fail "$1: P1 '$(session 10.0.0.10)', FRR has had '$n' sessions, want 1"
}
commit() { # <what> <commit options...>
	local what="$1" out; shift
	rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
	out=$(rc "$SOCK" commit "$@" 2>&1) || { fail "$what: $out"; return 1; }
	info "$what: committed"
	out=$(grep -iE "bgp|address .*(no BGP|still on)" <<<"$(grep -i warning <<<"$out")") && fail "$what: the commit warns: $out"
	return 0
}

# conf writes the configuration from these.
PORT_B="" D_ADDR="" P1="neighbor 10.0.0.10 { peer-as 65010; import all; }" P2="" P26="" P3="" MORE=""
conf() {
	cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}k { driver afpacket; address 10.0.2.1/24; }
    ${T}d { driver afpacket; table blue; $D_ADDR }
    $PORT_B
    $MORE
}
routing {
    table main { }
    table blue { }
    bgp {
        local-as 65001;
        router-id 10.0.2.1;
        filter all { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
        $P1
        $P2
        $P26
        $P3
    }
}
CONF
}
port_b() { PORT_B="${T}b { driver afpacket; $(printf 'address %s; ' "$@")}"; }

section "one upstream from the start, with traffic through it"
conf
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
DAEMON=$LASTPID
expect_eventually "the session with P1 is up" $UP_S up 10.0.0.10
expect_eventually "P1's route is in the RIB" 10 has 198.51.100.0/24
expect_ping "the client reaches the host behind P1" $T-c 198.51.100.10
innns $T-c ping -i 0.05 198.51.100.10 >"$RUNDIR/ping.txt" 2>&1 & PING=$!; _PIDS+=($PING)
p1_same "at the start"

section "a second upstream on an interface added now (the ports restart)"
bird_run 2 65020 10.0.1.1 - passive
port_b 10.0.1.1/24
P2="neighbor 10.0.1.10 { peer-as 65020; import all; }"
conf; commit "add e581b and P2"
expect_eventually "P2 is up, dialled by Teraplane (it never dials itself)" $UP_S up 10.0.1.10
expect_eventually "P2's route is in the RIB" 10 has 203.0.113.0/24
expect_ping "the client reaches the host behind P2" $T-c 203.0.113.10
bird_run 2 65020 10.0.1.1 - elsewhere
expect_eventually "its route leaves with the old BIRD" 10 lacks 203.0.113.0/24
expect_eventually "P2 is up, accepted by Teraplane (it answers no dial)" $UP_S up 10.0.1.10
p1_same "after the second upstream"

section "an address and a neighbor in another table, and an IPv6 pair, without a port restart"
bird_run 3 65030 10.0.3.1 - either
bird_run 2 65020 10.0.1.1 2001:db8:1::1 either
D_ADDR="address 10.0.3.1/24;"
P3="neighbor 10.0.3.10 { peer-as 65030; table blue; import all; }"
port_b 10.0.1.1/24 2001:db8:1::1/64
P26="neighbor 2001:db8:1::10 { peer-as 65020; import all; }"
conf; commit "add P3 in blue and P2's IPv6 session"
expect_eventually "P3 is up in table blue" $UP_S up 10.0.3.10
expect_eventually "P2's IPv6 session is up" $UP_S up 2001:db8:1::10
expect_eventually "its IPv6 route is in the RIB" 10 has 2001:db8:cafe::/48
expect_tcp_open "10.0.3.1 accepts connections on port 179" $T-3 10.0.3.1 179
expect_tcp_open "2001:db8:1::1 accepts connections on port 179" $T-2 2001:db8:1::1 179
p1_same "after both"

section "a second address on an interface, and a neighbor told to use it"
expect_eventually "P2 is up" $UP_S up 10.0.1.10
bird_run 2 65020 10.0.1.5 2001:db8:1::1 either
port_b 10.0.1.1/24 10.0.1.5/24 2001:db8:1::1/64
P2="neighbor 10.0.1.10 { peer-as 65020; local-address 10.0.1.5; import all; }"
conf; commit "P2 from 10.0.1.5"
expect_eventually "P2 is up from its new source" $UP_S up 10.0.1.10
from=$(innns $T-2 ss -Htn state established | awk '$3 ~ /^10\.0\.1\.10[:%]/ {split($4,a,":"); print a[1]}' | sort -u)
[ "$from" = 10.0.1.5 ] && pass "the connection P2 has is with 10.0.1.5" || fail "P2 has a connection with '$from', want 10.0.1.5"
expect_tcp_refused "10.0.1.1 accepts no connection on port 179 any more" $T-2 10.0.1.1 179
p1_same "after the new source"

section "an interface renumbered, the bgp block as it was"
expect_eventually "P3's route is in the RIB" 10 has 192.0.2.0/24 blue
D_ADDR="address 10.0.3.7/24;"
conf; commit "e581d is 10.0.3.7 now"
expect_eventually "P3's route is withdrawn" $GONE_S lacks 192.0.2.0/24 blue
innns $T-3 ip neigh flush dev eth0
expect_tcp_open "10.0.3.7 accepts connections on port 179" $T-3 10.0.3.7 179
expect_tcp_refused "10.0.3.1 accepts none" $T-3 10.0.3.1 179
up 10.0.3.10 && fail "P3 knows 10.0.3.1 only, and has a session" || pass "P3, which knows 10.0.3.1 only, has no session"
bird_run 3 65030 10.0.3.7 - either
expect_eventually "P3 is up with 10.0.3.7" $UP_S up 10.0.3.10
expect_eventually "and its route is back" 10 has 192.0.2.0/24 blue
p1_same "after the other interface moved"

section "a commit whose port restart fails is undone, and BGP is as it was"
KEEP_P2="$P2" KEEP_B="$PORT_B"
MORE="${T}none { driver afpacket; address 10.0.9.1/24; }"
port_b 10.0.1.8/24
P2="neighbor 10.0.1.10 { peer-as 65020; import all; }" P26="" ; conf
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) && fail "the commit with an interface that does not exist was taken" ||
	{ grep -q "previous config restored" <<<"$out" && pass "the port restart failed and the previous configuration is back" || fail "the commit failed another way: $out"; }
MORE="" P2="$KEEP_P2" PORT_B="$KEEP_B" P26="neighbor 2001:db8:1::10 { peer-as 65020; import all; }"
for n in 10.0.0.10 10.0.1.10 2001:db8:1::10 10.0.3.10; do expect_eventually "$n is up" $UP_S up $n; done
expect_tcp_open "10.0.1.5 accepts connections on port 179" $T-2 10.0.1.5 179
expect_tcp_refused "10.0.1.8, of the commit that failed, accepts none" $T-2 10.0.1.8 179
p1_same "after the failed commit"

section "the address of a session taken away and put back, with another one beside it"
# P2 accepts 10.0.1.5 only, and no local-address says so.
P2="neighbor 10.0.1.10 { peer-as 65020; import all; }"
port_b 10.0.1.5/24 10.0.1.1/24 2001:db8:1::1/64
conf; commit "P2 without a local-address"
expect_eventually "P2 is up" $UP_S up 10.0.1.10
port_b 10.0.1.1/24 2001:db8:1::1/64
conf; commit "10.0.1.5 taken away"
expect_eventually "P2, which accepts 10.0.1.5 only, is down" $GONE_S down 10.0.1.10
expect_ok "10.0.1.5 set again, after the other one" rc "$SOCK" set interfaces ${T}b address 10.0.1.5/24
out=$(rc "$SOCK" commit 2>&1 | plain | tr -s '\n ' ' ')
expect_eventually "P2's session is back with it" $UP_S up 10.0.1.10
grep -qF "neighbor 10.0.1.10 uses source address 10.0.1.5, the one its last session was from (a restart would use 10.0.1.1)" <<<"$out" && pass "the commit says that P2 is back on 10.0.1.5" || fail "the commit said: $out"
out=$(rc "$SOCK" show bgp neighbor 10.0.1.10 2>&1 | plain)
grep -qE "^source: +10\.0\.1\.5$" <<<"$out" && grep -q "a restart of the router would use 10.0.1.1" <<<"$out" && pass "show bgp neighbor has both addresses" || fail "show bgp neighbor: $out"
p1_same "after the address was put back"

section "a peer that changes to the other address"
bird_run 2 65020 10.0.1.1 2001:db8:1::1 either
expect_eventually "P2, which accepted 10.0.1.5, is down" 10 down 10.0.1.10
out=$(rc "$SOCK" show bgp neighbor 10.0.1.10 2>&1 | plain)
grep -q "the router tries this address and 10.0.1.1 in turn" <<<"$out" && pass "show bgp neighbor says that it tries 10.0.1.1 in turn" || fail "show bgp neighbor: $out"
expect_eventually "P2, which accepts 10.0.1.1 only now, is up with nothing done here" $TURN_S up 10.0.1.10
out=$(rc "$SOCK" show bgp neighbor 10.0.1.10 2>&1 | plain)
grep -qE "^source: +10\.0\.1\.1$" <<<"$out" && pass "its source is 10.0.1.1" || fail "show bgp neighbor: $out"
p1_same "after the peer changed"

section "removed, added with commit -confirm, and rolled back by the timer"
expect_eventually "P2's route is in the RIB" $UP_S has 203.0.113.0/24
PORT_B="${T}b { driver afpacket; }" P2="" P26=""
conf; commit "P2 and its addresses removed"
expect_eventually "P2's route is withdrawn" $GONE_S lacks 203.0.113.0/24
innns $T-2 ip neigh flush dev eth0
expect_tcp_refused "10.0.1.5 accepts no connection" $T-2 10.0.1.5 179
bird_run 2 65020 10.0.1.1 - either
port_b 10.0.1.1/24; P2="neighbor 10.0.1.10 { peer-as 65020; import all; }"
conf; commit "P2 added, to be confirmed" -confirm 20s
expect_eventually "P2 is up while the commit waits" 18 up 10.0.1.10
# The route comes a moment after the session: gone means it was there.
expect_eventually "and its route is in the RIB" 10 has 203.0.113.0/24
expect_eventually "rolled back: P2's route is withdrawn" 30 lacks 203.0.113.0/24
[ -z "$(session 10.0.1.10)" ] && pass "P2 is not a neighbor any more" || fail "P2 is still listed: $(session 10.0.1.10)"
expect_tcp_refused "10.0.1.1 accepts no connection" $T-2 10.0.1.1 179
p1_same "to the end"

section "healthy"
kill -INT "$PING" 2>/dev/null; pkill -INT -P "$PING" 2>/dev/null; wait "$PING" 2>/dev/null
info "the client's ping through P1: $(grep transmitted "$RUNDIR/ping.txt")"
expect_ping "the client still reaches the host behind P1" $T-c 198.51.100.10
kill -0 "$DAEMON" 2>/dev/null && pass "the daemon is the one from the start" || fail "the daemon is gone"
panics=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['panics'])" 2>/dev/null)
[ "$panics" = 0 ] && pass "panics counter is zero" || fail "panics: '$panics'"
[ "$FAIL" -gt 0 ] && { rc "$SOCK" show bgp 2>/dev/null | plain | sed 's/^/    bgp: /'; tail -30 "$LASTLOG" | sed 's/^/    log: /'; }
finish
