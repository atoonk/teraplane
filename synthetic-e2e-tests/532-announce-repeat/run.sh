#!/usr/bin/env bash
# 532 - A link that comes up has the announcement again, at growing
#       intervals, and never more than once a second.
#
#        r1 (a1; a2, a3 and a4 arrive by commit)
#         |
#        lan1 --- host h
#
# Lab 530 holds the announcement itself, and lab 531 the links it goes to.
# This one holds when:
#   - a link that was down for longer than any timer has the announcement
#     when it is back, and 1, 2, 4, 8, 16 and 32 seconds after that;
#   - a link that had them all is done: it flaps, and nothing is sent;
#   - a commit that restarts no port, with the link down: the address is
#     announced when the link is back. With the link up it is announced
#     once, then;
#   - a restart and a commit without one owe addresses of the same port:
#     both are announced, neither twice in a row;
#   - a link that flaps is announced on at most once a second, and one that
#     went down part of the way has the whole of it when it is back, as
#     has one whose port a later commit restarted;
#   - a switch port that is up and does not forward yet (spanning tree): the
#     hosts hear the announcement once it does.
# Each is read from a capture at the host.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
T=e532
S1="$RUNDIR/$T-1.sock"
A1=${T}a1 A2=${T}a2 A3=${T}a3 A4=${T}a4

is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: got [$2], want [$3]"; }
stopcap() { kill "$@" 2>/dev/null; wait "$@" 2>/dev/null; }
# times <pcap> <address> : when each announcement of the address was captured
times() {
	tcpdump -tt -nne -r "$1" 2>/dev/null | grep -E "who-has $2 .*tell $2,|tgt is $2," |
		grep -E "^[0-9.]* $MAC1 " | awk '{print $1}'
}
said() { times "$1" "$2" | grep -c .; }
# told <what> <pcap> <address> [<least gap, seconds>] : the address is
# announced, and never twice within the gap
told() {
	local t n gap
	t=$(times "$2" "$3")
	n=$(printf '%s' "$t" | grep -c .)
	gap=$(printf '%s\n' "$t" | awk 'NR > 1 && (m == "" || $1 - p < m) { m = $1 - p } { p = $1 } END { print (m == "" ? 99 : m) }')
	if [ "$n" -ge 1 ] && awk "BEGIN { exit !($gap >= ${4:-0.5}) }"; then pass "$1 ($n in the capture, never twice within ${4:-0.5} s)"
	else fail "$1: $n in the capture, the closest two ${gap} s apart"; fi
}
# after <pcap> <address> : the announcements, in seconds after the first
after() { times "$1" "$2" | awk 'NR == 1 { b = $1 } { printf "%s%.1f", (NR > 1 ? " " : ""), $1 - b }'; }
# onschedule <what> <pcap> <address> : seven, at 0 1 2 4 8 16 and 32 seconds
onschedule() {
	local got; got=$(after "$2" "$3")
	if echo "$got" | awk '{ split("0 1 2 4 8 16 32", w, " "); if (NF != 7) exit 1; for (i = 1; i <= 7; i++) { d = $i - w[i]; if (d < -0.35 || d > 0.35) exit 1 } }'
	then pass "$1: at [$got] s"; else fail "$1: at [$got] s, want 0 1 2 4 8 16 32"; fi
}
commit() { # <what> <expect restart: yes|no>
	rc "$S1" show diff >"$RUNDIR/plan.out" 2>&1
	rc "$S1" commit >"$RUNDIR/commit.out" 2>&1 || { fail "$1: commit failed: $(head -3 "$RUNDIR/commit.out")"; rc "$S1" discard >/dev/null 2>&1; return 1; }
	if [ "$2" = yes ]; then
		grep -qi "restart" "$RUNDIR/plan.out" && pass "$1: committed, and the plan names a port restart" || { fail "$1: the plan names no port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; }
	else
		grep -qi "restart" "$RUNDIR/plan.out" && { fail "$1: the plan names a port restart"; sed 's/^/    /' "$RUNDIR/plan.out"; } || pass "$1: committed, no port restart"
	fi
}
logged() { grep -c "$1" "$LASTLOG" 2>/dev/null; }

section "Topology"
vrswitch $T-sw lan1 lan2
vrport $A1 $T-sw a1 lan1
vrport $A2 $T-sw a2 lan2
vrport $A3 $T-sw a3 lan2
vrport $A4 $T-sw a4 lan2
vrhost $T-h $T-sw h0 lan1 198.51.100.10/24 198.51.100.2 2001:db8:2::10/64 2001:db8:2::2
MAC1=$(cat /sys/class/net/$A1/address)
cat >"$RUNDIR/r1.conf" <<CONF
system { hostname r1; }
interfaces {
    $A1 { driver afpacket; address 198.51.100.2/24; address 2001:db8:2::2/64; }
}
routing { table main { } }
CONF
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
expect_ping "host -> r1" $T-h 198.51.100.2

section "a link that is down for 22 seconds, and then up"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/sched.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A2 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.3/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::3/64 >/dev/null
commit "two addresses on the port whose link is down, and a port added" yes
sleep 22
UP=$(date +%s.%N)
ip -n $T-sw link set a1 up
sleep 34
stopcap $CAP
onschedule "the IPv4 address is announced seven times" "$RUNDIR/sched.pcap" 198.51.100.3
onschedule "the IPv6 address is announced seven times" "$RUNDIR/sched.pcap" 2001:db8:2::3
FIRST=$(times "$RUNDIR/sched.pcap" 198.51.100.3 | head -1)
awk "BEGIN { exit !(${FIRST:-0} - $UP < 1) }" && pass "the first is within a second of the link coming up" || fail "the first is at $FIRST, the link came up at $UP"
is "the address that did not change is not announced" "$(said "$RUNDIR/sched.pcap" 198.51.100.2)" 0
[ "$(logged "announcement waits for a link to come up")" -ge 1 ] && pass "the log says the announcement waits for the link" || fail "the log does not say it waits"
[ "$(logged "announced on a link that came up")" -ge 1 ] && pass "and that it was sent when the link came up" || fail "the log does not say it was sent"

section "the link that had them all flaps"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/done.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down; sleep 1; ip -n $T-sw link set a1 up
sleep 3
stopcap $CAP
is "nothing is announced again" "$(said "$RUNDIR/done.pcap" 198.51.100.3)" 0

section "a commit that restarts no port, with the link down"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/live.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A1 address 198.51.100.4/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::4/64 >/dev/null
commit "two addresses on the port whose link is down" no
sleep 2
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAP
told "the IPv4 address is announced when the link is back" "$RUNDIR/live.pcap" 198.51.100.4
told "the IPv6 address is announced when the link is back" "$RUNDIR/live.pcap" 2001:db8:2::4
is "the addresses the port had are not announced" "$(said "$RUNDIR/live.pcap" 198.51.100.3)" 0
expect_ping "host -> the address" $T-h 198.51.100.4

section "the same commit with the link up, and nothing owed"
# What the section before owes is paid 32 seconds after the link came up.
sleep 31
capture $T-h eth0 "arp or icmp6" "$RUNDIR/once.pcap"; CAP=$_CAP_PID
rc "$S1" set interfaces $A1 address 198.51.100.5/24 >/dev/null
commit "an address on the port whose link is up" no
sleep 3
stopcap $CAP
is "the address is announced once" "$(said "$RUNDIR/once.pcap" 198.51.100.5)" 1
is "and nothing else is" "$(said "$RUNDIR/once.pcap" 198.51.100.4)" 0

section "an address of a restart and an address of a commit without one, the link down"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/mix.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A2 linux-cp on >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.6/24 >/dev/null
commit "an address on the dark port, and another port reopened" yes
sleep 1
rc "$S1" set interfaces $A1 address 198.51.100.7/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::7/64 >/dev/null
commit "two more addresses on the dark port" no
sleep 1
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAP
for a in 198.51.100.6 198.51.100.7 2001:db8:2::7; do
	told "$a is announced when the link is back" "$RUNDIR/mix.pcap" $a
done
expect_ping "host -> the address of the restart" $T-h 198.51.100.6
expect_ping6 "host -> the address of the commit without one, IPv6" $T-h 2001:db8:2::7

section "the same two commits with the link up"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/mixup.pcap"; CAP=$_CAP_PID
rc "$S1" set interfaces $A3 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.8/24 >/dev/null
commit "an address on the port, and a port added" yes
sleep 0.3
rc "$S1" set interfaces $A1 address 198.51.100.9/24 >/dev/null
commit "another address on the port" no
sleep 3
stopcap $CAP
told "the address of the restart is announced, and the second commit does not send it again" "$RUNDIR/mixup.pcap" 198.51.100.8
N=$(said "$RUNDIR/mixup.pcap" 198.51.100.9)
[ "$N" -ge 1 ] && pass "the address of the second commit is announced ($N in the capture)" || fail "the address of the second commit is not announced"

section "a link that flaps"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/flap.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A3 linux-cp on >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.11/24 >/dev/null
commit "an address on the dark port, and another port reopened" yes
for i in 1 2 3 4 5 6 7 8 9 10; do
	ip -n $T-sw link set a1 up; sleep 0.3
	ip -n $T-sw link set a1 down; sleep 0.3
done
ip -n $T-sw link set a1 up
sleep 3
stopcap $CAP
told "the address is announced, at most once a second over ten flaps" "$RUNDIR/flap.pcap" 198.51.100.11 0.8
N=$(said "$RUNDIR/flap.pcap" 198.51.100.11)
[ "$N" -le 10 ] && pass "no more than the seconds that passed ($N)" || fail "announced $N times in nine seconds"

section "a switch port that is up and does not forward yet"
# Spanning tree, no edge port: the switch port listens and learns for twice
# the forward delay, and drops what the router sends meanwhile.
ip -n $T-sw link set lan1 type bridge stp_state 1 forward_delay 300
fwd() { ip netns exec $T-sw bridge link show dev "$1" | grep -q "state forwarding"; }
wait_for 30 fwd a1 && wait_for 30 fwd h0 || fail "the switch ports never forward"
capture $T-h eth0 "arp or icmp6" "$RUNDIR/stp.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A4 driver afpacket >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.12/24 >/dev/null
rc "$S1" set interfaces $A1 address 2001:db8:2::12/64 >/dev/null
commit "two addresses on the dark port, and a port added" yes
sleep 1
ip -n $T-sw link set a1 up
sleep 1.5
fwd a1 && fail "the switch port forwards already: the section shows nothing" || pass "1.5 s after the link came up the switch port does not forward: $(ip netns exec $T-sw bridge link show dev a1 | grep -o 'state [a-z]*')"
is "and the host has heard nothing" "$(said "$RUNDIR/stp.pcap" 198.51.100.12)" 0
wait_for 30 fwd a1 || fail "the switch port never forwards"
sleep 11
stopcap $CAP
N=$(said "$RUNDIR/stp.pcap" 198.51.100.12)
[ "$N" -ge 1 ] && pass "the host hears the IPv4 address once the switch port forwards ($N)" || fail "the host never hears the IPv4 address"
N=$(said "$RUNDIR/stp.pcap" 2001:db8:2::12)
[ "$N" -ge 1 ] && pass "the host hears the IPv6 address ($N)" || fail "the host never hears the IPv6 address"
expect_ping "host -> the address" $T-h 198.51.100.12
ip -n $T-sw link set lan1 type bridge stp_state 0

section "a link that goes down part of the way, and comes back"
# It had the announcement three times. What it has when it is back is the
# whole of it from the start, not the rest.
capture $T-h eth0 "arp or icmp6" "$RUNDIR/again.pcap"; CAP=$_CAP_PID
ip -n $T-sw link set a1 down
rc "$S1" set interfaces $A4 linux-cp on >/dev/null
rc "$S1" set interfaces $A1 address 198.51.100.13/24 >/dev/null
commit "an address on the dark port, and another port reopened" yes
sleep 1
ip -n $T-sw link set a1 up
sleep 2.6
DOWN=$(date +%s.%N)
ip -n $T-sw link set a1 down
sleep 1
BACK=$(date +%s.%N)
ip -n $T-sw link set a1 up
sleep 9.5
stopcap $CAP
is "the link had the announcement three times in 2.6 s" "$(times "$RUNDIR/again.pcap" 198.51.100.13 | awk -v d="$DOWN" '$1 < d' | grep -c .)" 3
GOT=$(times "$RUNDIR/again.pcap" 198.51.100.13 | awk -v b="$BACK" '$1 >= b { if (f == "") f = $1; printf "%s%.1f", (n++ ? " " : ""), $1 - f }')
if echo "$GOT" | awk '{ split("0 1 2 4 8", w, " "); if (NF != 5) exit 1; for (i = 1; i <= 5; i++) { d = $i - w[i]; if (d < -0.35 || d > 0.35) exit 1 } }'
then pass "back up, it has the announcement from the start: at [$GOT] s"; else fail "back up, the announcement is at [$GOT] s, want 0 1 2 4 8"; fi

section "the ports are restarted again part of the way"
# Nothing of the second commit is for this interface. Its link has been
# through a restart all the same, and has the whole of it from the start.
capture $T-h eth0 "arp or icmp6" "$RUNDIR/twice.pcap"; CAP=$_CAP_PID
rc "$S1" set interfaces $A1 address 198.51.100.14/24 >/dev/null
rc "$S1" delete interfaces $A4 linux-cp >/dev/null
commit "an address, and another port reopened" yes
sleep 2.6
SECOND=$(date +%s.%N)
rc "$S1" set interfaces $A4 linux-cp on >/dev/null
commit "the other port reopened again" yes
sleep 9.5
stopcap $CAP
is "the link had the announcement three times in 2.6 s" "$(times "$RUNDIR/twice.pcap" 198.51.100.14 | awk -v d="$SECOND" '$1 < d' | grep -c .)" 3
GOT=$(times "$RUNDIR/twice.pcap" 198.51.100.14 | awk -v b="$SECOND" '$1 >= b { if (f == "") f = $1; printf "%s%.1f", (n++ ? " " : ""), $1 - f }')
if echo "$GOT" | awk '{ split("0 1 2 4 8", w, " "); if (NF != 5) exit 1; for (i = 1; i <= 5; i++) { d = $i - w[i]; if (d < -0.35 || d > 0.35) exit 1 } }'
then pass "after the second restart it has the announcement from the start: at [$GOT] s"; else fail "after the second restart the announcement is at [$GOT] s, want 0 1 2 4 8"; fi

rc "$S1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
finish
