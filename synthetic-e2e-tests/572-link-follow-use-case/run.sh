#!/usr/bin/env bash
# 572 - What follows the link state, as one operator's router: static routes,
# connected routes, a directly connected BGP neighbor, a bond and an irb unit,
# in one topology, seen at the router and at a BGP peer that only observes.
#
#   [host 10.9.0.2] -- e572h 10.9.0.1/24
#   Teraplane AS 65001
#     e572a 10.0.0.1/24 ---------- eth0     10.0.0.2   [upstream A: BIRD AS 65010,
#       vlan 100 10.0.100.1/24 --- eth0.100 10.0.100.2   announces 192.0.2.0/24]
#     e572b 10.0.1.1/24 ---------- eth0     10.0.1.2   [upstream B: BIRD AS 65020,
#                                                         the observer]
#     bond0 10.0.9.1/24 +-- e572m0 ==== m0 --+ kernel bond (static) 10.0.9.2
#                       +-- e572m1 ==== m1 --+
#     irb.10 10.66.0.1/24, bd1: e572i0 -- i0, e572i1 -- i1
#
#   0.0.0.0/0     { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }  floating: A, then B
#   198.18.5.0/24 { next-hop 10.0.0.2; }     through port a
#   198.18.6.0/24 { next-hop 10.0.100.2; }   through a's VLAN unit
#   198.18.7.0/24 { next-hop 10.0.9.2; }     through the bond
#   bgp { redistribute connected; redistribute static; }, hold time 90 s with
#   both peers, so no hold timer explains a change inside the bounds below.
#   203.0.113.1 is on A and on B: the host's ping to it follows the default.
#
# With no commit:
#   - port a loses its carrier: within GONE_BOUND_S the statics through a and
#     through its VLAN unit are out of the FIB, the default is on its backup
#     and the host's ping is still answered, a's subnet and its VLAN unit's
#     are out of the RIB while the router's own addresses stay, A is held for
#     its link (not shut down), and B has neither A's prefix nor a's subnets
#     and statics. Nothing of it returns for as long as a is down;
#   - a back: all of it returns, A Established again, the default on A;
#   - one member of the bond down changes nothing; both down withdraw the
#     bond's subnet and its static everywhere; one back returns them;
#   - one member of the bridge domain down changes nothing; both down
#     withdraw the irb unit's subnet everywhere; one back returns it;
# and with `link-follow disable` committed on a, a's carrier lost withdraws
# nothing and A is not held. B's session to the router is the same one from
# start to end.
#
# Every step is one wait, under one deadline, for the whole expected state:
# one query each of `show interfaces`, `show rib`, `show routes`, `show bgp`
# and of B's BIRD per look, each compared as a whole. A query that fails
# reads "error", which no expectation matches. What a step then reports is
# the last look, one line per part.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-300}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
kbond_need
T=e572
SOCK="$RUNDIR/$T.sock"
# A look is five queries and takes about 60 ms. Measured over three runs on
# a shared box (load 2.5): the whole state 62, 62 and 61 ms after the loss,
# at the first look each time. The bound holds some sixteen looks.
GONE_BOUND_S=${GONE_BOUND_S:-1}
LINK_BOUND_S=${LINK_BOUND_S:-3}
# The up hold (a second), then for A a connection and the OPEN exchange with
# a BIRD that retries every 2 s.
RETURN_BOUND_S=${RETURN_BOUND_S:-30}
# Pings the host may lose while the default moves: 20 pings at 50 ms = the
# 1 s bound.
LOSS_BOUND=${LOSS_BOUND:-20}
PA=10.0.0.2 PB=10.0.1.2 PV=10.0.100.2 PBOND=10.0.9.2 DST=203.0.113.1
CA=10.0.0.0/24 CV=10.0.100.0/24 CB=10.0.1.0/24 CH=10.9.0.0/24 CBOND=10.0.9.0/24 CIRB=10.66.0.0/24
DEF=0.0.0.0/0 SA=198.18.5.0/24 SV=198.18.6.0/24 SBOND=198.18.7.0/24 LEARNED=192.0.2.0/24
OWN="10.0.0.1/32 10.0.1.1/32 10.0.100.1/32 10.0.9.1/32 10.66.0.1/32 10.9.0.1/32"

section "Topology"
nsadd $T-h; nsadd $T-ua; nsadd $T-ub; nsadd $T-sw; nsadd $T-l2
vlink ${T}h $T-h eth0
vlink ${T}a $T-ua eth0
vlink ${T}b $T-ub eth0
mlink ${T}m0 $T-sw m0; mlink ${T}m1 $T-sw m1
vlink ${T}i0 $T-l2 i0; vlink ${T}i1 $T-l2 i1
innns $T-h ip addr add 10.9.0.2/24 dev eth0
innns $T-h ip route add default via 10.9.0.1
innns $T-ua ip addr add $PA/24 dev eth0
ip -n $T-ua link add link eth0 name eth0.100 type vlan id 100
ip -n $T-ua link set eth0.100 up
innns $T-ua ip addr add $PV/24 dev eth0.100
innns $T-ua ip addr add $DST/32 dev lo
innns $T-ua ip route add $CH via 10.0.0.1
innns $T-ub ip addr add $PB/24 dev eth0
innns $T-ub ip addr add $DST/32 dev lo
innns $T-ub ip route add $CH via 10.0.1.1
for ns in $T-ua $T-ub; do
	innns $ns tc qdisc add dev eth0 ingress
	innns $ns tc filter add dev eth0 ingress protocol ip u32 match ip dst $DST/32 match ip protocol 1 0xff action ok
done
kbond_static $T-sw sb $PBOND/24 m0 m1

cat >"$RUNDIR/teraplane.conf" <<CONF
system { hostname $T; }
interfaces {
    ${T}h  { driver afpacket; address 10.9.0.1/24; }
    ${T}a  { driver afpacket; address 10.0.0.1/24; vlan 100 { address 10.0.100.1/24; } }
    ${T}b  { driver afpacket; address 10.0.1.1/24; }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0  { bond { member ${T}m0; member ${T}m1; } address 10.0.9.1/24; }
    ${T}i0 { driver afpacket; bridge-domain bd1; }
    ${T}i1 { driver afpacket; bridge-domain bd1; }
    irb { unit 10 { address 10.66.0.1/24; } }
}
bridge-domains {
    bd1 { l3-interface irb.10; }
}
routing {
    table main {
        route $DEF { next-hop $PA; next-hop $PB distance 30; }
        route $SA { next-hop $PA; }
        route $SV { next-hop $PV; }
        route $SBOND { next-hop $PBOND; }
    }
    bgp {
        local-as 65001;
        router-id 10.0.1.1;
        redistribute connected;
        redistribute static;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor $PA { peer-as 65010; import accept-all; export accept-all; }
        neighbor $PB { peer-as 65020; import accept-all; export accept-all; }
    }
}
CONF
bird_conf() { # <rid> <as> <peer> <export filter> [<a line of its own>]
	cat <<CONF
router id $1;
protocol device { }
${5:-}
protocol bgp teraplane {
    local as $2;
    neighbor $3 as 65001;
    hold time 90;
    connect delay time 1;
    connect retry time 2;
    ipv4 { import all; export $4; };
}
CONF
}
bird_conf $PA 65010 10.0.0.1 "where source = RTS_STATIC" "protocol static { ipv4; route $LEARNED blackhole; }" >"$RUNDIR/birda.conf"
bird_conf $PB 65020 10.0.1.1 "none" >"$RUNDIR/birdb.conf"

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-ua bird -f -c "$RUNDIR/birda.conf" -s "$RUNDIR/birda.ctl" >"$RUNDIR/birda.log" 2>&1 & _PIDS+=($!)
innns $T-ub bird -f -c "$RUNDIR/birdb.conf" -s "$RUNDIR/birdb.ctl" >"$RUNDIR/birdb.log" 2>&1 & _PIDS+=($!)

plain() { sed 's/\x1b\[[0-9;]*m//g'; }
canon() { tr ' ' '\n' | grep . | LC_ALL=C sort | tr '\n' ' ' | sed 's/ $//'; }
BIRDC() { innns $T-u$1 birdc -s "$RUNDIR/bird$1.ctl" "${@:2}" 2>/dev/null; }
IFS_SEEN="${T}a ${T}a.100 ${T}m0 ${T}m1 bond0 ${T}i0 ${T}i1 irb.10"

# --- one look: every part of the state, each from one query -----------------
declare -A L=() W=()
# interfaces, as routing sees each: routed, not-routed(<why>), or
# ignored(link <state>) with link-follow disabled.
look_ifs() {
	rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c '
import json, sys
rows = {i["name"]: i for i in json.load(sys.stdin)}
out = []
for n in sys.argv[1:]:
    i = rows.get(n)
    if i is None: s = "missing"
    elif i.get("linkFollowDisabled"): s = "ignored(link %s)" % i.get("link", "-")
    elif "eligible" not in i: s = "not-followed"
    elif i["eligible"]: s = "routed"
    else: s = "not-routed(%s)" % i.get("operReason", "")
    out.append("%s=%s" % (n.split("'$T'")[-1], s))
print(" ".join(out))' $IFS_SEEN 2>/dev/null || echo error
}
# The RIB's active routes: the connected subnets, the router's own
# addresses, the statics with their next hops, and whether A's prefix is one.
look_rib() {
	local o
	o=$(rc "$SOCK" show rib 2>/dev/null | plain) && grep -q "^PREFIX" <<<"$o" || { L[rib_conn]=error L[own]=error L[rib_static]=error L[learned]=error; return; }
	o=$(awk '$1 ~ /^[0-9.]+\/[0-9]+$/ && ($6 == "active" || $7 == "active")' <<<"$o")
	L[rib_conn]=$(awk '$2 == "connected" { print $1 }' <<<"$o" | canon)
	L[own]=$(awk '$2 == "local" { print $1 }' <<<"$o" | canon)
	L[rib_static]=$(awk '$2 == "static" { print $1 ">" $5 }' <<<"$o" | canon)
	if awk -v p=$LEARNED '$1 == p && $2 == "bgp" { f = 1 } END { exit !f }' <<<"$o"; then L[learned]=yes; else L[learned]=no; fi
}
look_fib() {
	local o
	o=$(rc "$SOCK" show routes 2>/dev/null | plain) && grep -q "^PREFIX" <<<"$o" || { L[fib_conn]=error L[fib_static]=error; return; }
	L[fib_conn]=$(awk '$1 ~ /^[0-9.]+\/[0-9]+$/ && $2 == "connected" { print $1 }' <<<"$o" | canon)
	L[fib_static]=$(awk '$1 ~ /^[0-9.]+\/[0-9]+$/ && $3 == "static" { print $1 ">" $2 }' <<<"$o" | canon)
}
# A neighbor's session as `show bgp` lists it: up, held:<why> (how long is
# left out), not-started:<why> for one the speaker refused, or another state
# by its name.
look_bgp() {
	local o n row
	o=$(rc "$SOCK" show bgp 2>/dev/null | plain) && grep -q "^NEIGHBOR" <<<"$o" || { L[sess_a]=error L[sess_b]=error; return; }
	for n in a b; do
		[ $n = a ] && row=$(awk -v n=$PA '$1 == n' <<<"$o") || row=$(awk -v n=$PB '$1 == n' <<<"$o")
		case "$row" in
		"") L[sess_$n]=error ;;
		*ESTABLISHED*) L[sess_$n]=up ;;
		*"IDLE (not started: "*) L[sess_$n]=$(sed -E 's/.*IDLE \(not started: (.*)\).*/not-started:\1/' <<<"$row") ;;
		*"IDLE ("*) L[sess_$n]=$(sed -E 's/.*IDLE \((.*)[,;] held [0-9hms]+\).*/held:\1/' <<<"$row") ;;
		*) L[sess_$n]=$(awk '{ print $4 }' <<<"$row") ;;
		esac
	done
}
# B's table, one snapshot: what the router originates as a whole set, and
# apart from it whether A's prefix is there.
look_obs() {
	local o all
	o=$(BIRDC b show route) && grep -q "^BIRD" <<<"$o" && grep -q "^Table master4" <<<"$o" || { L[obs]=error L[obs_learned]=error; return; }
	all=$(awk '$1 ~ /^[0-9.]+\/[0-9]+$/ { print $1 }' <<<"$o")
	L[obs]=$(grep -vxF "$LEARNED" <<<"$all" | canon)
	if grep -qxF "$LEARNED" <<<"$all"; then L[obs_learned]=present; else L[obs_learned]=absent; fi
}
look() {
	L[ifs]=$(look_ifs); look_rib; look_fib; look_bgp; look_obs
	L[conn]="rib[${L[rib_conn]}] fib[${L[fib_conn]}]"
	L[static]="rib[${L[rib_static]}] fib[${L[fib_static]}]"
	L[bgp]="A=${L[sess_a]} B=${L[sess_b]} A's prefix in the RIB: ${L[learned]}"
}
PARTS="ifs static conn own bgp obs obs_learned"
declare -A LABEL=(
	[ifs]="interfaces, as routing sees them"
	[static]="static routes"
	[conn]="connected subnets"
	[own]="the router's own addresses"
	[bgp]="BGP at the router"
	[obs]="observer B, what the router originates"
	[obs_learned]="observer B, A's prefix"
)

# --- the expected state, from what is up -------------------------------------
# A: up, down, or nofollow-up / nofollow-down (link-follow disable on a);
# M0 M1 I0 I1: up or down.
A=up M0=up M1=up I0=up I1=up
want() {
	local a av bond=down irb=down routed=yes ifa conn stat
	[ $M0 = up ] || [ $M1 = up ] && bond=up
	[ $I0 = up ] || [ $I1 = up ] && irb=up
	st() { [ "$1" = up ] && echo routed || echo "not-routed($2)"; }
	case $A in
	up) ifa="a=routed a.100=routed" ;;
	down) ifa="a=not-routed(carrier) a.100=not-routed(carrier)"; routed=no ;;
	nofollow-up) ifa="a=ignored(link up) a.100=ignored(link up)" ;;
	nofollow-down) ifa="a=ignored(link down) a.100=ignored(link down)" ;;
	esac
	W[ifs]="$ifa m0=$(st $M0 carrier) m1=$(st $M1 carrier) bond0=$(st $bond carrier) i0=$(st $I0 carrier) i1=$(st $I1 carrier) irb.10=$(st $irb members-down)"
	conn="$CB $CH" stat=""
	if [ $routed = yes ]; then
		conn="$conn $CA $CV"; stat="$DEF>$PA $SA>$PA $SV>$PV"
		W[bgp]="A=up B=up A's prefix in the RIB: yes"; W[obs_learned]=present
	else
		stat="$DEF>$PB"
		W[bgp]="A=held:link down on ${T}a B=up A's prefix in the RIB: no"; W[obs_learned]=absent
	fi
	[ $bond = up ] && { conn="$conn $CBOND"; stat="$stat $SBOND>$PBOND"; }
	[ $irb = up ] && conn="$conn $CIRB"
	conn=$(canon <<<"$conn"); stat=$(canon <<<"$stat")
	W[conn]="rib[$conn] fib[$conn]"
	W[static]="rib[$stat] fib[$stat]"
	W[own]=$(canon <<<"$OWN")
	W[obs]=$(sed 's/>[^ ]*//g' <<<"$conn $stat" | canon)
}
matches() { local k; look; for k in $PARTS; do [ "${L[$k]}" = "${W[$k]}" ] || return 1; done; }
# The first step that fails dumps the router's whole state then and there,
# while it is still what the step saw.
DUMPED=""
dump_once() { [ -n "$DUMPED" ] || { DUMPED=1; info "the state at the first failed step ($1):"; dump; }; }
# expect_state <desc> <seconds>: the whole expected state within the deadline;
# then one line per part, from the last look.
expect_state() {
	local k ok=1
	want
	wait_for "$2" matches || ok=0
	for k in $PARTS; do
		if [ "${L[$k]}" = "${W[$k]}" ]; then pass "$1: ${LABEL[$k]}: ${L[$k]}"
		else fail "$1: ${LABEL[$k]}: have '${L[$k]}', want '${W[$k]}'"; fi
	done
	if [ $ok = 1 ]; then info "the whole state after ${WAIT_ELAPSED_MS}ms"
	else info "not the whole state within $2 s"; dump_once "$1"; fi
}
# stays <desc> <seconds>: the expected state at every look for that long.
stays() {
	local end=$((SECONDS + $2)) n=0 k bad=""
	declare -A first=()
	want
	while [ $SECONDS -lt $end ]; do
		look; n=$((n + 1))
		for k in $PARTS; do
			[ "${L[$k]}" = "${W[$k]}" ] || [ -n "${first[$k]:-}" ] || { first[$k]="look $n: '${L[$k]}'"; bad=1; }
		done
		sleep 0.1
	done
	for k in $PARTS; do
		[ -z "${first[$k]:-}" ] || fail "$1: ${LABEL[$k]} changed at ${first[$k]}, want '${W[$k]}' throughout"
	done
	if [ -n "$bad" ]; then dump_once "$1"
	elif [ $n -ge 3 ]; then pass "$1: the same whole state at each of $n looks in $2 s"
	else fail "$1: only $n looks in $2 s"; fi
}

# --- the host's traffic ------------------------------------------------------
icmp_at() { innns $T-u$1 tc -s filter show dev eth0 ingress | awk '/Sent/ { print $4; f = 1; exit } END { if (!f) print 0 }'; }
# reach <a|b> <what>: the host's pings to DST are answered, and came in at
# that upstream and not at the other.
reach() {
	local at=$1 other=b a0 o0 an on ok=0 i
	[ $at = b ] && other=a
	# The first packet to a neighbor not yet resolved starts the resolution.
	innns $T-h ping -c1 -W1 $DST >/dev/null 2>&1
	a0=$(icmp_at $at); o0=$(icmp_at $other)
	for i in 1 2 3 4 5; do innns $T-h ping -c1 -W1 $DST >/dev/null 2>&1 && ok=$((ok + 1)); done
	an=$(($(icmp_at $at) - a0)); on=$(($(icmp_at $other) - o0))
	[ $ok = 5 ] && pass "$2: 5 of 5 pings from the host to $DST answered" || fail "$2: $ok of 5 pings from the host to $DST answered"
	[ $an -ge 5 ] && [ $on = 0 ] && pass "$2: they came in at upstream ${at^^} ($an; $on at ${other^^})" ||
		fail "$2: $an came in at ${at^^} and $on at ${other^^}, want all at ${at^^}"
}
b_since() { BIRDC b show protocols teraplane | awk '$1 == "teraplane" && $6 == "Established" { print $5 }'; }
same_session() { # <when>
	local now; now=$(b_since)
	[ -n "$B_SINCE" ] && [ "$now" = "$B_SINCE" ] && pass "$1: B's session is the one from the start (since $B_SINCE)" ||
		fail "$1: B's session is Established since '$now', was '$B_SINCE'"
}
neighbor() { rc "$SOCK" show bgp neighbor "$1" 2>/dev/null | plain; }
dump() {
	local c
	for c in "show interfaces" "show rib" "show routes" "show bgp"; do rc "$SOCK" $c 2>&1 | plain | sed "s/^/    $c: /"; done
	BIRDC b show route | sed 's/^/    bird B: /'
	grep -E "bgp: neighbor (held|hold released)|routing eligibility changed" "$LASTLOG" | tail -30 | sed 's/^/    log: /'
}

section "baseline: everything present, at the router and at the observer"
expect_state "baseline" 60
for p in a b; do
	BIRDC $p show protocols all teraplane | grep -qE "Hold timer: +[0-9.]+/90" && pass "hold time 90 s negotiated with ${p^^}" ||
		fail "hold time with ${p^^}: $(BIRDC $p show protocols all teraplane | grep -i 'hold timer')"
done
B_SINCE=$(b_since)
[ -n "$B_SINCE" ] && pass "B's session Established since $B_SINCE" || fail "B does not say since when its session is Established"
reach a "baseline"

section "port a loses its carrier: statics, connected routes and the BGP neighbor follow within ${GONE_BOUND_S} s"
innns $T-h ping -i 0.05 -c 80 -W1 $DST >"$RUNDIR/ping.out" 2>&1 & PINGPID=$!
sleep 1 # some of the 80 pings before the loss, most after
innns $T-ua ip link set eth0 down
A=down
expect_state "a down" "$GONE_BOUND_S"
n=$(neighbor $PA)
grep -qE "^state: +IDLE \(link down on ${T}a" <<<"$n" && pass "show bgp neighbor: A is IDLE (link down on ${T}a)" ||
	fail "show bgp neighbor: $(grep -i '^state' <<<"$n")"
grep -q "not shut down: it starts by itself when ${T}a is up and routed again" <<<"$n" && pass "show bgp neighbor says A is not shut down, and what it waits for" ||
	fail "show bgp neighbor does not say the hold is no shutdown: $(grep -A1 -i '^state' <<<"$n" | tr '\n' ' ')"
wait $PINGPID 2>/dev/null
sent=$(awk '/packets transmitted/ { print $1 }' "$RUNDIR/ping.out"); got=$(awk '/packets transmitted/ { print $4 }' "$RUNDIR/ping.out")
if [ "${sent:-0}" = 80 ] && [ -n "$got" ]; then
	[ $((sent - got)) -le "$LOSS_BOUND" ] && pass "the host's pings across the loss: $got of $sent answered (at most $LOSS_BOUND may be lost)" ||
		fail "the host's pings across the loss: $got of $sent answered, more than $LOSS_BOUND lost"
else
	fail "the host's ping gave no count: $(tail -2 "$RUNDIR/ping.out" | tr '\n' ' ')"
fi
reach b "a down"
stays "a down: nothing returns" 5
same_session "a down"

section "port a back: everything returns, A Established, the default on its primary"
innns $T-ua ip link set eth0 up
# Linux took A's route to the host away with its link.
innns $T-ua ip route replace $CH via 10.0.0.1
A=up
expect_state "a back" "$RETURN_BOUND_S"
reach a "a back"
same_session "a back"

section "bond: one member down changes nothing"
ip -n $T-sw link set m0 down
M0=down
expect_state "one bond member down" "$LINK_BOUND_S"
stays "one bond member down: nothing moves" 2

section "bond: both members down, its subnet and its static are withdrawn everywhere"
ip -n $T-sw link set m1 down
M1=down
expect_state "bond down" "$LINK_BOUND_S"
info "show interfaces: $(rc "$SOCK" show interfaces 2>/dev/null | plain | awk '$1 == "bond0" { print $1, $NF }')"
stays "bond down: nothing returns" 2

section "bond: one member back returns them"
ip -n $T-sw link set m1 up
M1=up
expect_state "bond back on one member" "$RETURN_BOUND_S"

section "irb: one member of its bridge domain down changes nothing"
ip -n $T-l2 link set i0 down
I0=down
expect_state "one irb member down" "$LINK_BOUND_S"
stays "one irb member down: nothing moves" 2

section "irb: both members down, its subnet is withdrawn everywhere"
ip -n $T-l2 link set i1 down
I1=down
expect_state "irb down" "$LINK_BOUND_S"
stays "irb down: nothing returns" 2

section "irb: one member back returns it"
ip -n $T-l2 link set i1 up
I1=up
expect_state "irb back on one member" "$RETURN_BOUND_S"
same_session "after the bond and the irb"

section "link-follow disable on a: its carrier lost withdraws nothing, and A is not held"
out=$(rc "$SOCK" set interfaces ${T}a link-follow disable 2>&1) && pass "link-follow disable on a set" ||
	fail "set rejected: $(head -2 <<<"$out" | tr '\n' ' ')"
out=$(rc "$SOCK" commit -comment "link-follow disable on a" 2>&1)
case "$out" in *omplete* | *ommitted*) pass "link-follow disable on a committed" ;; *) fail "commit rejected: $(head -2 <<<"$out" | tr '\n' ' ')" ;; esac
A=nofollow-up
expect_state "link-follow disabled, a up" "$LINK_BOUND_S"
innns $T-ua ip link set eth0 down
A=nofollow-down
# A stays up with its prefix only because the 90 s hold timer has not expired within this step.
expect_state "link-follow disabled, a down" "$LINK_BOUND_S"
stays "link-follow disabled, a down: nothing is withdrawn" 5

section "one hold of A in all of it, and B never bounced"
holds=$(grep -c "bgp: neighbor held: " "$LASTLOG"); releases=$(grep -c "bgp: neighbor hold released" "$LASTLOG")
[ "$holds" = 1 ] && [ "$releases" = 1 ] && pass "one hold and one release of A logged" || fail "holds logged: $holds, releases: $releases, want one of each"
same_session "end"

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
# The count itself, from the JSON, where it is always listed: a query that
# fails, or an answer without it, is not a count of zero.
panics=$(rc "$SOCK" -json show counters 2>/dev/null | python3 -c "import json,sys;print(json.load(sys.stdin)['panics'])" 2>/dev/null)
case "$panics" in
0) pass "panics counter is zero" ;;
"") fail "show counters gave no panic count" ;;
*) fail "panics: $panics" ;;
esac
[ "$FAIL" -gt 0 ] && [ -z "$DUMPED" ] && dump
finish
