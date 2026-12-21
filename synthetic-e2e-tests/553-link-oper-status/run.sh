#!/usr/bin/env bash
# 553 - the link of a port, and of its VLAN unit, follows the carrier, told by the kernel.
#
#   peer a 192.0.2.10 -- e553a (afpacket, vlan 100) Teraplane e553b (afxdp generic, vlan 200) -- peer b 198.51.100.10
#                                                           e553c (afpacket, added by commit) -- peer c 198.18.53.10
#
# Setting the PEER's end of a veth down leaves our end administratively up but
# without carrier. The daemon follows its ports' netdevs by netlink, so what it
# holds itself to is the time from the `ip link set` to the API reading the new
# state (LINK_BOUND_MS, measured and printed), not a poll interval. For each port:
#   - the API and `show interfaces` read link up with a since time;
#   - the peer's end down: the API reads down within LINK_BOUND_MS (it answers
#     from the daemon's state, not from a sampler tick), the VLAN unit with it, the since time moves on and
#     `teractl events` prints a link event;
#   - the peer's end up again: the same the other way, and the peer reaches the
#     router once more.
# A port added by a commit (a port restart) is followed from its opening, and a
# netdev deleted and created again under its name stays down: the port is
# bound to the device it opened.
#
# Whether routing may use a port (`eligible`) follows its link, damped: it goes
# with the link when that is lost, within the same bound, and comes back a
# second after the link does (the up hold), not with it.
source "$(dirname "$0")/../lib/common.sh"
T=e553
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_MS=${LINK_BOUND_MS:-200}

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 192.0.2.10/24 dev eth0
innns $T-b ip addr add 198.51.100.10/24 dev eth0
innns $T-c ip addr add 198.18.53.10/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 192.0.2.1/24; vlan 100 { address 203.0.113.1/25; } }
    ${T}b { driver afxdp; generic; address 198.51.100.1/24; vlan 200 { address 203.0.113.129/25; } }
}
routing { table main { } }
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
rc "$SOCK" events >"$RUNDIR/events.log" 2>&1 &
_PIDS+=("$!")

# iff <name> <field> : one field of GET /v1/state/interfaces/<name>
iff() { api "$SOCK" "http://x/v1/state/interfaces/$1" | python3 -c "import sys,json; print(json.load(sys.stdin)['result'].get('$2',''))"; }
link_is() { [ "$(iff "$1" link)" = "$2" ]; }
state_col() { rc "$SOCK" show interfaces 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk -v n="$1" '$1==n{print $NF}'; }
LAT=0
# flip <ns> <up|down> <port> : set the peer's end, and poll the API until it reads
# the port so; LAT is the time that took in ms, from before the peer's command
# (which includes starting it) to the first answer that has the new state. The
# API answers from the runner's state, so this is the daemon's detection time
# plus a few ms of the poll.
flip() {
	local ns=$1 dir=$2 port=$3 t0 now
	t0=$(date +%s%3N)
	innns "$ns" ip link set eth0 "$dir"
	while :; do
		api "$SOCK" "http://x/v1/state/interfaces/$port" | grep -q "\"link\":\"$dir\"" && break
		now=$(date +%s%3N)
		[ $((now - t0)) -gt 2000 ] && return 1
	done
	LAT=$(( $(date +%s%3N) - t0 ))
}
expect_lat() { # <what>
	[ "$LAT" -le "$LINK_BOUND_MS" ] && pass "$1: read back from the API in ${LAT} ms (bound ${LINK_BOUND_MS})" || fail "$1: read back from the API after ${LAT} ms (bound ${LINK_BOUND_MS})"
}

for spec in "${T}a:$T-a:100:afpacket:192.0.2.1" "${T}b:$T-b:200:afxdp:198.51.100.1"; do
	IFS=: read -r port ns vid drv raddr <<<"$spec"
	unit=$port.$vid

	section "$port ($drv): link up at the start"
	expect_eventually "$port reads link up" 5 link_is $port up
	expect_eventually "$unit reads link up" 5 link_is $unit up
	[ "$(state_col $port)" = up ] && pass "show interfaces: $port STATE up" || fail "STATE: '$(state_col $port)'"
	s0=$(iff $port linkSince)
	[ -n "$s0" ] && pass "$port linkSince $s0" || fail "$port has no linkSince"
	[ "$(iff $unit linkSince)" = "$s0" ] && pass "$unit has its port's time" || fail "$unit since '$(iff $unit linkSince)'"

	section "$port: the peer's end goes down"
	sleep 1.1 # linkSince is in whole seconds: let the change fall in a later one
	if flip $ns down $port; then expect_lat "$port down"; else fail "$port: the API still reads the old state after 2 s"; fi
	link_is $unit down && pass "$unit reads down with its port" || fail "$unit reads $(iff $unit link)"
	[ "$(state_col $port)" = "down(carrier)" ] && pass "show interfaces: $port STATE down(carrier)" || fail "STATE: '$(state_col $port)'"
	rc "$SOCK" show interfaces $port 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qF "$port link down since" &&
		pass "show interfaces $port says link down since" || fail "no 'link down since' line for $port"
	s1=$(iff $port linkSince)
	[[ "$s1" > "$s0" ]] && pass "since moved on: $s0 -> $s1" || fail "since did not move: $s0 -> $s1"
	expect_eventually "teractl events: $port ($drv): down" 3 grep -qF "$port ($drv): down" "$RUNDIR/events.log"

	section "$port: the peer's end comes back"
	sleep 1.1
	if flip $ns up $port; then expect_lat "$port up"; else fail "$port: the API still reads the old state after 2 s"; fi
	link_is $unit up && pass "$unit reads up with its port" || fail "$unit reads $(iff $unit link)"
	s2=$(iff $port linkSince)
	[[ "$s2" > "$s1" ]] && pass "since moved on: $s1 -> $s2" || fail "since did not move: $s1 -> $s2"
	expect_eventually "teractl events: $port ($drv): up" 3 grep -qF "$port ($drv): up" "$RUNDIR/events.log"
	expect_eventually "the peer reaches the router over $port again" 5 innns $ns ping -c1 -W1 $raddr
done

section "${T}a: routing may use a port while its link is up, and again a second after it comes back"
elig_is() { [ "$(iff "$1" eligible)" = "$2" ]; } # True | False, as python prints the field
expect_eventually "${T}a is eligible" 3 elig_is ${T}a True
elig_is ${T}a.100 True && pass "${T}a.100 is eligible with its port" || fail "${T}a.100 eligible reads '$(iff ${T}a.100 eligible)'"
[ -z "$(iff ${T}a operReason)" ] && pass "${T}a has no operReason while it is simply up" || fail "operReason is '$(iff ${T}a operReason)'"
t0=$(date +%s%3N); LAT=-1
innns $T-a ip link set eth0 down
while [ $(($(date +%s%3N) - t0)) -le 2000 ]; do
	if api "$SOCK" "http://x/v1/state/interfaces/${T}a" | grep -q '"eligible":false'; then LAT=$(($(date +%s%3N) - t0)); break; fi
done
if [ "$LAT" -ge 0 ]; then expect_lat "${T}a not eligible"; else fail "${T}a: the API still reads eligible 2 s after the peer's end went down"; fi
# Why, as the kernel has it: a veth whose peer is down reads lowerlayerdown or
# down, by the kernel's version and by whether it finds the peer (in another
# namespace, as here, 6.8 does not and says down). Either is the reason.
why=$(iff ${T}a operReason); kernel=$(cat /sys/class/net/${T}a/operstate)
case "$kernel" in lowerlayerdown) want=lower-layer-down ;; down) want=carrier ;; *) want="(operstate $kernel)" ;; esac
[ "$why" = "$want" ] && pass "operReason says why: $why (the kernel's operstate is $kernel)" || fail "operReason is '$why', want $want (the kernel's operstate is $kernel)"
elig_is ${T}a.100 False && pass "${T}a.100 is not eligible with its port" || fail "${T}a.100 eligible reads '$(iff ${T}a.100 eligible)'"
if flip $T-a up ${T}a; then expect_lat "${T}a link up"; else fail "${T}a: the API still reads link down after 2 s"; fi
t_up=$(date +%s%3N)
sleep 0.2
if elig_is ${T}a False && link_is ${T}a up; then pass "200 ms after the link came up it reads up, and ${T}a is not eligible yet (operReason $(iff ${T}a operReason))"
else fail "200 ms after the link came up: link $(iff ${T}a link), eligible $(iff ${T}a eligible)"; fi
# The up hold is 1 s, doubled for each recent loss: this port lost its link
# earlier in the lab, so it may wait 2 s.
if wait_for 4 elig_is ${T}a True; then pass "${T}a is eligible again $(($(date +%s%3N) - t_up)) ms after its link came up (the up hold, 1 or 2 s)"
else fail "${T}a is not eligible 4 s after its link came up (operReason $(iff ${T}a operReason))"; fi
elig_is ${T}a.100 True && pass "${T}a.100 is eligible again with its port" || fail "${T}a.100 eligible reads '$(iff ${T}a.100 eligible)'"
[ -z "$(api "$SOCK" "http://x/v1/state/interfaces" | python3 -c "import sys,json; print(''.join(i['name'] for i in json.load(sys.stdin)['result'] if ('eligible' in i) != ('link' in i)))")" ] &&
	pass "every interface that has a link has eligible, and no other" || fail "eligible and link are not on the same interfaces"

section "${T}c: a port added by a commit (a port restart) is followed from its opening"
# Across the restart: ${T}b is down going into it and stays down, ${T}a is up;
# both keep the time they last changed, since nothing changed.
if flip $T-b down ${T}b; then pass "${T}b is down before the restart"; else fail "${T}b: the API still reads up after 2 s"; fi
since_a=$(iff ${T}a linkSince); since_b=$(iff ${T}b linkSince)
rc "$SOCK" set interfaces ${T}c driver afpacket >/dev/null
rc "$SOCK" set interfaces ${T}c address 198.18.53.1/24 >/dev/null
rc "$SOCK" show diff >"$RUNDIR/plan.out" 2>&1
rc "$SOCK" commit >"$RUNDIR/commit.out" 2>&1 && pass "committed" || { fail "commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$SOCK" discard >/dev/null 2>&1; }
grep -qi restart "$RUNDIR/plan.out" && pass "the plan names a port restart" || fail "the plan names no port restart"
for p in ${T}a ${T}c; do
	expect_eventually "after the restart $p reads link up" 5 link_is $p up
done
link_is ${T}b down && pass "${T}b is still down after the restart" || fail "${T}b reads $(iff ${T}b link) after the restart"
elig_is ${T}a True && elig_is ${T}c True && pass "${T}a and ${T}c are eligible after the restart" || fail "after the restart eligible reads ${T}a '$(iff ${T}a eligible)', ${T}c '$(iff ${T}c eligible)'"
elig_is ${T}b False && pass "${T}b is still not eligible after the restart (operReason $(iff ${T}b operReason))" || fail "${T}b eligible reads '$(iff ${T}b eligible)' after the restart"
[ -n "$since_a" ] && [ "$(iff ${T}a linkSince)" = "$since_a" ] && pass "${T}a keeps its time across the restart ($since_a)" ||
	fail "${T}a since $(iff ${T}a linkSince), was $since_a before the restart"
[ -n "$since_b" ] && [ "$(iff ${T}b linkSince)" = "$since_b" ] && pass "${T}b keeps its time across the restart ($since_b)" ||
	fail "${T}b since $(iff ${T}b linkSince), was $since_b before the restart"
if flip $T-b up ${T}b; then pass "${T}b comes up after the restart"; else fail "${T}b: the API still reads down after 2 s"; fi
sleep 1.1
if flip $T-c down ${T}c; then expect_lat "${T}c down"; else fail "${T}c: the API still reads the old state after 2 s"; fi
link_is ${T}c down && pass "${T}c reads down" || fail "${T}c reads $(iff ${T}c link)"
link_is ${T}a up && pass "${T}a still reads up" || fail "${T}a reads $(iff ${T}a link)"
sleep 1.1
if flip $T-c up ${T}c; then expect_lat "${T}c up"; else fail "${T}c: the API still reads the old state after 2 s"; fi

section "${T}a: its netdev is deleted and created again under the same name"
ip link del ${T}a
expect_eventually "the deleted netdev reads down" 2 link_is ${T}a down
[ "$(iff ${T}a linkReason)" = netdev-gone ] && pass "the API says the netdev is gone" || fail "linkReason is '$(iff ${T}a linkReason)', want netdev-gone"
elig_is ${T}a False && [ "$(iff ${T}a operReason)" = gone ] && pass "${T}a is not eligible, operReason gone" || fail "eligible '$(iff ${T}a eligible)', operReason '$(iff ${T}a operReason)'; want False, gone"
rc "$SOCK" show interfaces ${T}a 2>/dev/null | grep -q "netdev this port opened was deleted" && pass "teractl says the netdev was deleted" ||
	fail "teractl does not say the netdev was deleted"
expect_ok "the netdev is created again" ip link add ${T}a type veth peer name eth0 netns $T-a
expect_ok "its end is set up" ip link set ${T}a up
expect_ok "the peer's end is set up" ip -n $T-a link set eth0 up
sleep 0.5
link_is ${T}a down && pass "${T}a stays down: the port is bound to the device it opened" || fail "${T}a reads $(iff ${T}a link) over a device it did not open"
rc "$SOCK" show interfaces >/dev/null 2>&1 && pass "the daemon still answers" || fail "the daemon does not answer"

if grep -qE "^panic|^goroutine [0-9]+ " "$LASTLOG"; then fail "the daemon log has a panic or a stack"; else pass "no panic or stack in the daemon log"; fi
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
