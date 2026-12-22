#!/usr/bin/env bash
# 576 - A route burst with a neighbor on an irb unit: the built-in speaker
# learns thousands of routes from one neighbor and announces them to four
# others, two of them behind an irb unit and two on a routed port, and every
# one of them ends with exactly the routes announced.
#
#   [p BIRD AS64621] - e576p    10.76.0.1/24                 session "plain"
#                      e576p.300  10.76.3.1/24               session "vlan"
#   [b BIRD AS64629] = e576m0, e576m1  bond0 10.76.9.1/24    announces the burst
#   [i BIRD AS64627] - e576i    bd7 (untagged member) \ irb.7 10.76.7.1/24
#   [j BIRD AS64628] - e576j    vlan 70 in bd7        /
#
# What the speaker sends to i and j goes through the forwarding graph (the
# bridge domain picks the member port and its tag); what it sends to p and b
# is written to their ports. All of it comes out of the host stack by one
# queue of 2048 packets and one pump. A packet for the graph is a command to
# a worker, which waits for the runner's sequencer; a route batch of 15,000
# holds that for 10 to 15 ms. When the pump itself made those commands, one
# for each packet, it fell behind during a burst, the queue filled, and the
# packets dropped there were p's as much as i's: 5,000 routes left p short
# of thousands until TCP caught up, and 20,000 took p's sessions down on
# write timeouts. The pump now hands a packet for the graph to a queue of
# its own (8192), emptied by another goroutine a batch to a command, and
# waits for no worker.
#
# The burst is b's: 1000, 5000 and 20000 /26s, each withdrawn again, twice
# over on one daemon, every step waited for; then 5000 announced, withdrawn
# and 20000 announced back to back with no wait in between, which shows
# that the last state is reached and nothing about the two before it.
#
# At every step: the exact number of burst routes at each of p's two
# sessions, at i and at j, within CONV_BOUND_S; all five sessions
# ESTABLISHED; and no host-stack packet lost since the sessions came up, by
# any of the counters that would say so: queue-full, graph-queue-full,
# refused (the dataplane had no buffer), no-dataplane, no-table and
# send-errors. Each step's line says how long it took and how deep the two
# queues have been. Over the whole run: packets went both ways out, the
# graph's several to a command, five sessions came up and none went down,
# and no write to a neighbor failed.
#
# A counter that is zero is not printed, and neither is anything when the
# daemon does not answer. A missing drop counter is read as zero only from
# an answer that holds the counter of packets the stack queued, which is
# never zero here.
#
# Needs bird2 and the bonding driver (skips otherwise).
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-600}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
kbond_need
T=e576
SOCK="$RUNDIR/$T.sock"
# Measured on a shared box: 20000 routes are at all four sessions 2 to 4 s
# after BIRD is told, and gone as fast. The bound is for a loaded box.
CONV_BOUND_S=${CONV_BOUND_S:-30}
plain() { sed 's/\x1b\[[0-9;]*m//g'; }

section "Topology"
nsadd $T-p; nsadd $T-b; nsadd $T-i; nsadd $T-j
vlink ${T}p $T-p eth0; vlink ${T}m0 $T-b m0; vlink ${T}m1 $T-b m1; vlink ${T}i $T-i eth0; vlink ${T}j $T-j eth0
for l in p j; do
	ip link set ${T}$l mtu 1504                    # 1500 + the 802.1Q tag
	ethtool -K ${T}$l rxvlan off txvlan off >/dev/null 2>&1
	innns $T-$l ip link set eth0 mtu 1504
	innns $T-$l ethtool -K eth0 rxvlan off txvlan off >/dev/null 2>&1
done
innns $T-p ip addr add 10.76.0.2/24 dev eth0
ip -n $T-p link add link eth0 name eth0.300 type vlan id 300
ip -n $T-p link set eth0.300 up
innns $T-p ip addr add 10.76.3.2/24 dev eth0.300
kbond_static $T-b sb 10.76.9.2/24 m0 m1
innns $T-i ip addr add 10.76.7.2/24 dev eth0
ip -n $T-j link add link eth0 name eth0.70 type vlan id 70
ip -n $T-j link set eth0.70 up
innns $T-j ip addr add 10.76.7.3/24 dev eth0.70

cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}p { driver afpacket; mtu 1504; address 10.76.0.1/24; vlan 300 { address 10.76.3.1/24; } }
    ${T}m0 { driver afpacket; }
    ${T}m1 { driver afpacket; }
    bond0 { bond { member ${T}m0; member ${T}m1; } address 10.76.9.1/24; }
    ${T}i { driver afpacket; bridge-domain bd7; }
    ${T}j { driver afpacket; mtu 1504; vlan 70 { bridge-domain bd7; } }
    irb { unit 7 { address 10.76.7.1/24; } }
}
bridge-domains { bd7 { l3-interface irb.7; } }
routing {
    bgp {
        local-as 64601; router-id 10.76.0.1;
        redistribute connected;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.76.0.2 { peer-as 64621; import any; export any; }
        neighbor 10.76.3.2 { peer-as 64621; import any; export any; }
        neighbor 10.76.9.2 { peer-as 64629; import any; export any; }
        neighbor 10.76.7.2 { peer-as 64627; import any; export any; }
        neighbor 10.76.7.3 { peer-as 64628; import any; export any; }
    }
}
EOC
# A short hold time: a session whose packets stop for 9 s goes down, and is
# seen to.
bgp() { # <name> <local> <as> <neighbor>
	echo "protocol bgp $1 { local $2 as $3; neighbor $4 as 64601; connect retry time 2; hold time 9; error wait time 1,2; error forget time 5;
    ipv4 { import all; export where source = RTS_STATIC; }; }"
}
hdr() { echo "router id $1; log stderr all; protocol device { }
protocol static s4 { ipv4; route $2 blackhole; }"; }
{ hdr 10.76.0.2 198.51.110.0/24; bgp plain 10.76.0.2 64621 10.76.0.1; bgp vlan 10.76.3.2 64621 10.76.3.1; } >"$RUNDIR/bird-p.conf"
{ hdr 10.76.9.2 198.51.119.0/24; bgp bond 10.76.9.2 64629 10.76.9.1; echo "include \"$RUNDIR/burst.conf\";"; } >"$RUNDIR/bird-b.conf"
{ hdr 10.76.7.2 198.51.117.0/24; bgp irb 10.76.7.2 64627 10.76.7.1; } >"$RUNDIR/bird-i.conf"
{ hdr 10.76.7.3 198.51.118.0/24; bgp irb 10.76.7.3 64628 10.76.7.1; } >"$RUNDIR/bird-j.conf"
# burst <n> : b's burst is n /26s of 100.64.0.0/10, from the first
burst() {
	awk -v n="$1" 'BEGIN { print "protocol static burst { ipv4;"
		for (i = 0; i < n; i++) printf " route 100.%d.%d.%d/26 blackhole;\n", 64 + int(i / 1024), int(i / 4) % 256, (i % 4) * 64
		print "}" }' >"$RUNDIR/burst.conf"
}
BIRDC() { local n="$1"; shift; innns $T-$n birdc -s "$RUNDIR/bird-$n.ctl" "$@" 2>/dev/null; }
announce() { burst "$1"; BIRDC b configure | grep -q "Reconfigur" || fail "b's BIRD refused its configuration with $1 routes"; }
# got <ns> <protocol> : how many burst routes the session holds; "error" when BIRD does not say
got() { BIRDC "$1" show route in 100.64.0.0/10 protocol "$2" count | awk '/ of .* routes/ { print $1; f = 1 } END { if (!f) print "error" }'; }
up_count() { rc "$SOCK" show bgp 2>/dev/null | plain | grep -c ESTABLISHED; }
# snap : one answer to `show counters`, or failure: the daemon did not
# answer, or the answer lacks what it cannot lack
snap() {
	local c
	c=$(rc "$SOCK" show counters 2>/dev/null | plain) || return 1
	grep -qE '^host-stack enqueued +[1-9]' <<<"$c" || return 1
	printf '%s\n' "$c"
}
# val <answer> <counter> : its value in that answer, 0 when it is not printed
val() { awk -v k="$2" 'index($0, k) == 1 { n = split(k, w, " "); print $(n + 1); f = 1; exit } END { if (!f) print 0 }' <<<"$1"; }
# LOSS: the counters of host-stack packets that were not sent
LOSS=("drop queue-full" "drop graph-queue-full" "drop refused" "drop no-dataplane" "drop no-table" "send-errors")
LOSS_NAMES="queue-full, graph-queue-full, refused, no-dataplane, no-table, send-errors"
# lost : their values, in that order; "error" without an answer
lost() {
	local c k out=""
	c=$(snap) || { echo error; return; }
	for k in "${LOSS[@]}"; do out="$out $(val "$c" "host-stack $k")"; done
	echo "${out# }"
}
high() { local c; c=$(snap) || { echo "no answer"; return; }; echo "queue high-water $(val "$c" "host-stack queue high-water") of 2048, graph-queue high-water $(val "$c" "host-stack graph-queue high-water") of 8192"; }

burst 0
birds=()
for n in p b i j; do
	ip netns exec $T-$n bird -f -c "$RUNDIR/bird-$n.conf" -s "$RUNDIR/bird-$n.ctl" >"$RUNDIR/bird-$n.log" 2>&1 &
	birds+=($!); _PIDS+=($!)
done
wait_for 5 test -S "$RUNDIR/bird-p.ctl" -a -S "$RUNDIR/bird-b.ctl" -a -S "$RUNDIR/bird-i.ctl" -a -S "$RUNDIR/bird-j.ctl" || fail "BIRD did not start"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit; }

section "Five sessions: two on a port and its VLAN unit, one on a bond, two behind an irb unit"
all_up() { [ "$(up_count)" = 5 ]; }
expect_eventually "all five sessions are ESTABLISHED" 40 all_up
all_up || { rc "$SOCK" show bgp 2>/dev/null | plain | sed 's/^/    /'; finish; exit; }
at_all() { [ "$(got p plain) $(got p vlan) $(got i irb) $(got j irb)" = "$1 $1 $1 $1" ]; }
expect_eventually "no burst route anywhere before the first burst" 15 at_all 0
# The sessions came up through ARP and a first SYN or two; what is counted
# from here on is the bursts'.
L0=$(lost); C0=$(snap)
[ "$L0" != error ] && pass "the host-stack counters are read ($LOSS_NAMES: $L0)" || { fail "show counters gives no host-stack counters"; finish; exit; }

# step <what> <n> : wait for exactly n burst routes at the four receiving
# sessions, and assert it with the sessions and the losses as they then are
step() {
	local what="$1" n="$2" up now
	if wait_for "$CONV_BOUND_S" at_all "$n"; then
		pass "$what: exactly $n burst routes at the port, its VLAN unit and both irb neighbors (${WAIT_ELAPSED_MS}ms)"
	else
		fail "$what: not $n burst routes at every receiving session within ${CONV_BOUND_S}s: port $(got p plain), VLAN unit $(got p vlan), irb untagged $(got i irb), irb VLAN $(got j irb)"
	fi
	up=$(up_count); now=$(lost)
	[ "$up" = 5 ] && [ "$now" = "$L0" ] && pass "$what: five sessions ESTABLISHED, no host-stack packet lost ($(high))" ||
		fail "$what: $up sessions ESTABLISHED; $LOSS_NAMES are '$now', were '$L0' ($(high))"
}

for round in 1 2; do
	section "Round $round: 1000, 5000 and 20000 routes, each announced and withdrawn"
	for n in 1000 5000 20000; do
		announce $n; step "round $round, $n announced" $n
		announce 0;  step "round $round, $n withdrawn" 0
	done
done

section "Back to back: 5000 announced, withdrawn and 20000 announced with no wait"
announce 5000; announce 0; announce 20000
step "back to back, the last of three configurations (20000)" 20000
announce 0; step "back to back, withdrawn" 0

section "The whole run"
C1=$(snap) || fail "show counters gives no answer at the end"
grep '^host-stack' <<<"${C1:-}" | sed 's/^/  .... /'
d() { echo $(( $(val "${C1:-}" "host-stack $1") - $(val "$C0" "host-stack $1") )); }   # <counter> : its increase over the bursts
sent=$(d sent); inj=$(d injected); bat=$(d "inject batches"); pk=$(d "inject packets")
[ "$sent" -gt 0 ] && pass "packets were written to the ports ($sent)" || fail "host-stack sent grew by $sent"
[ "$inj" -gt 0 ] && pass "packets went through the forwarding graph ($inj)" || fail "host-stack injected grew by $inj"
[ "$bat" -gt 0 ] && [ "$pk" -ge "$inj" ] && [ "$pk" -gt "$bat" ] &&
	pass "the graph's packets shared commands to the worker ($pk in $bat, $(awk -v p="$pk" -v b="$bat" 'BEGIN { printf "%.1f", p / b }') a command)" ||
	fail "inject batches grew by $bat and inject packets by $pk: no packet shared a command"
[ "$(lost)" = "$L0" ] && pass "no host-stack packet lost over the whole run ($(high))" || fail "$LOSS_NAMES are '$(lost)', were '$L0'"
ups=$(grep -c 'msg="Peer Up"' "$LASTLOG"); down=$(grep -c 'msg="Peer Down"' "$LASTLOG"); timeouts=$(grep -c "failed to send" "$LASTLOG")
[ "$ups" = 5 ] && [ "$down" = 0 ] && pass "the daemon's log has five sessions coming up and none going down" ||
	{ fail "the daemon's log has $ups sessions coming up and $down going down, want 5 and 0"; grep -E 'msg="Peer (Up|Down)"' "$LASTLOG" | tail -6 | sed 's/^/    /'; }
[ "$timeouts" = 0 ] && pass "no write to a neighbor failed" || { fail "$timeouts writes to a neighbor failed"; grep "failed to send" "$LASTLOG" | head -4 | sed 's/^/    /'; }
# An answer first: a show counters that failed lists no panic either.
if ! C=$(rc "$SOCK" show counters 2>/dev/null) || ! grep -q "host-stack enqueued" <<<"$C"; then fail "show counters gave no answer to read the panics from"
elif grep -qiE "panic.*[1-9]" <<<"$C"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
