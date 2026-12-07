#!/usr/bin/env bash
# 490 - The host kernel's copy on an afpacket port that has a twin.
#
# `driver afpacket` takes a copy of each frame; the frame still goes up the
# host kernel's stack on the port. With `linux-cp on` the kernel holds the
# router's addresses (on the twin) and its routes, so it answers that copy a
# second time and, when the host forwards, forwards it a second time. The
# neighbours see duplicates. Whether it happens is decided by host settings:
# IPv6 unless it is disabled on the port, IPv4 only when reverse-path filtering
# is off or the port kept an address.
#
# Teraplane does not drop anything on its own account. This lab holds it to
# what it does instead:
#
#   - it warns, in the log at boot and in `config validate` and `commit`, on a
#     host where the duplicate is real, and says nothing on a host where the
#     settings already prevent it
#   - TERAPLANE_AFPACKET_KERNEL_DROP=1 makes it drop the kernel's copy (a tc
#     ingress filter on the port, which runs after packet sockets): no
#     duplicates, the kernel still reaches the network through the twin, the
#     warning is gone
#   - the filter follows the configuration across a commit, is removed on a
#     clean stop, and one left by a killed run is removed by the next run that
#     does not ask for it. A clsact qdisc the operator made is left alone
#
#   host a 192.0.2.2, 2001:db8:1::2 --e490a [afpacket, linux-cp]-- Teraplane --e490b [afpacket, linux-cp]-- host b 198.51.100.2, 2001:db8:2::2
#
# The router runs in a namespace of its own, so that forwarding, IPv6 and
# reverse-path filtering can be set the way a plain host has them without
# touching the box. Every other lab sets `forwarding=0`, `disable_ipv6=1` and
# `arp off` on its ports, which is why none of them has ever seen this.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
T=e490; R=$T-r
SOCK="$RUNDIR/$T.sock"
CONF="$RUNDIR/teraplane.conf"
PA=${T}a; PB=${T}b
RUN=0; DPID=

rs() { innns $R sysctl -qw "$@"; }
flat() { sed 's/\x1b\[[0-9;]*m//g' | tr '\n' ' ' | tr -s ' '; }
# has_cut <port>: Teraplane's ingress drop filter is on the port.
has_cut() { innns $R tc filter show dev "$1" ingress 2>/dev/null | grep -q 'pref 1 matchall.*handle 0x7e7a'; }
has_clsact() { innns $R tc qdisc show dev "$1" 2>/dev/null | grep -q clsact; }
# dups <ns> <ping args>: duplicate replies to 50 pings. "lost" when a reply is
# missing, so that "no duplicates" can never be read off a dead path.
dups() {
	local out; out=$(innns "$1" ping -c 50 -i 0.02 -W1 "${@:2}" 2>&1 | grep transmitted)
	case $out in *" 50 received"*) ;; *) echo "lost"; return ;; esac
	case $out in *duplicates*) echo "$out" | sed 's/.*+\([0-9]*\) duplicates.*/\1/' ;; *) echo 0 ;; esac
}
FLOWS=("IPv6 through the router|-6 2001:db8:2::2" "IPv4 through the router|198.51.100.2"
       "IPv6 to the router's address|-6 2001:db8:1::1" "IPv4 to the router's address|192.0.2.1")
# every_flow <duplicated|clean>: all four flows answer, with or without duplicates.
every_flow() {
	local f d
	for f in "${FLOWS[@]}"; do
		d=$(dups $T-a ${f#*|})
		case "$1:$d" in
		*:lost)         fail "${f%%|*}: replies were lost" ;;
		duplicated:0)   fail "${f%%|*}: no duplicates; the lab cannot see the problem it tests" ;;
		duplicated:*)   pass "${f%%|*}: answered, with $d duplicates in 50" ;;
		clean:0)        pass "${f%%|*}: answered, no duplicates" ;;
		clean:*)        fail "${f%%|*}: $d duplicates in 50" ;;
		esac
	done
}
# start [VAR=value...]: the daemon inside the router's namespace, one log per run.
start() {
	RUN=$((RUN + 1)); LASTLOG="$RUNDIR/$T.$RUN.log"
	rm -f "$SOCK"
	ip netns exec $R env "$@" "$TERAPLANE" -config "$CONF" -socket "$SOCK" -state-dir "" -log-level info >"$LASTLOG" 2>&1 &
	DPID=$!; _PIDS+=("$DPID")
	wait_for 8 test -S "$SOCK" || { echo "FATAL: teraplane did not start"; sed 's/^/    /' "$LASTLOG"; exit 1; }
	wait_for 8 ip -n $R link show lcp-$PB || { echo "FATAL: no twin"; sed 's/^/    /' "$LASTLOG"; exit 1; }
}
stop() { kill "-${1:-TERM}" "$DPID" 2>/dev/null; wait "$DPID" 2>/dev/null; }
# warm: both peers resolved by the dataplane and by the kernel behind the twins.
warm() {
	wait_for 10 innns $T-a ping -c1 -W1 198.51.100.2
	wait_for 10 innns $T-a ping -6 -c1 -W1 2001:db8:2::2
	innns $T-a ping -c 5 -i 0.1 -W1 198.51.100.2 >/dev/null 2>&1
	innns $T-a ping -6 -c 5 -i 0.1 -W1 2001:db8:2::2 >/dev/null 2>&1
}
conf() { # conf <linux-cp line for port a>
	cat >"$CONF" <<EOF
system { hostname $T; }
interfaces {
    $PA { driver afpacket; address 192.0.2.1/24; address 2001:db8:1::1/64; $1 }
    $PB { driver afpacket; address 198.51.100.1/24; address 2001:db8:2::1/64; linux-cp on; }
}
EOF
}

nsadd $R
nsadd $T-a; vlink $PA $T-a eth0; ip link set $PA netns $R; ip -n $R link set $PA up
nsadd $T-b; vlink $PB $T-b eth0; ip link set $PB netns $R; ip -n $R link set $PB up
innns $T-a ip addr add 192.0.2.2/24 dev eth0;    innns $T-a ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
innns $T-b ip addr add 198.51.100.2/24 dev eth0; innns $T-b ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad
innns $T-a ip route add default via 192.0.2.1;    innns $T-a ip -6 route add default via 2001:db8:1::1
innns $T-b ip route add default via 198.51.100.1; innns $T-b ip -6 route add default via 2001:db8:2::1
# A plain host that routes: forwarding on, IPv6 on, no reverse-path filter
# (the kernel's own default, and what Debian ships).
exposed() {
	rs net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
	local d; for d in $PA $PB; do rs net.ipv4.conf.$d.rp_filter=0 net.ipv6.conf.$d.disable_ipv6=0; done
}
exposed
conf "linux-cp on;"

section "An exposed host: the duplicate is real, and Teraplane says so"
start
warm
every_flow duplicated
W=$(grep 'configuration warning' "$LASTLOG" | grep "interface $PA:")
[ -n "$W" ] && pass "the boot log carries a configuration warning for $PA" || fail "no configuration warning for $PA in the boot log"
echo "$W" | grep -q "also receives IPv4 and IPv6 on $PA (driver afpacket takes a copy" && pass "it names both families and the netdev" || fail "the warning does not name IPv4 and IPv6 on $PA: $W"
echo "$W" | grep -q "forwards transit packets a second time" && pass "it says the host forwards transit packets a second time" || fail "no mention of forwarding: $W"
echo "$W" | grep -q "TERAPLANE_AFPACKET_KERNEL_DROP=1" && pass "it names the knob" || fail "the warning does not name the knob: $W"
grep 'configuration warning' "$LASTLOG" | grep -q "interface $PB:" && pass "and one for $PB" || fail "no configuration warning for $PB"
OUT=$(rc "$SOCK" config validate 2>&1 | flat)
echo "$OUT" | grep -q "warning: interface $PA: the host kernel also receives" && pass "config validate shows the warning" || fail "config validate: $OUT"
rc "$SOCK" set system hostname ${T}x >/dev/null 2>&1
OUT=$(rc "$SOCK" commit -comment rename 2>&1 | flat)
echo "$OUT" | grep -q "warning: interface $PA: the host kernel also receives" && pass "a commit shows the warning" || fail "commit: $OUT"
has_cut $PA || has_cut $PB || has_clsact $PA || has_clsact $PB && fail "Teraplane put a filter on a port without being asked" || pass "nothing is dropped: no tc filter on either port"

section "The warning follows the host's settings"
rs net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
for d in $PA $PB; do rs net.ipv4.conf.$d.rp_filter=1; done
OUT=$(rc "$SOCK" config validate 2>&1 | flat)
echo "$OUT" | grep -q "interface $PA: the host kernel also receives IPv6 on $PA " && pass "reverse-path filtering on: the warning names IPv6 only" || fail "expected an IPv6-only warning: $OUT"
echo "$OUT" | grep -q "forwards transit" && fail "forwarding is off and the warning still says the host forwards: $OUT" || pass "forwarding off: it no longer says the host forwards"
[ "$(dups $T-a 198.51.100.2)" = 0 ] && [ "$(dups $T-a 192.0.2.1)" = 0 ] && pass "and IPv4 is in fact clean" || fail "IPv4 still duplicates with reverse-path filtering on"
[ "$(dups $T-a -6 2001:db8:2::2)" = 0 ] && pass "IPv6 through the router is in fact clean" || fail "IPv6 transit still duplicates with host forwarding off"
d=$(dups $T-a -6 2001:db8:1::1); [ "$d" != 0 ] && [ "$d" != lost ] && pass "IPv6 to the router's address is in fact still answered twice ($d duplicates)" || fail "IPv6 to the router's address: $d, expected duplicates"
for d in $PA $PB; do rs net.ipv6.conf.$d.disable_ipv6=1; done
OUT=$(rc "$SOCK" config validate 2>&1 | flat)
echo "$OUT" | grep -q "warning: interface" && fail "the host no longer takes a copy and the warning is still there: $OUT" || pass "IPv6 disabled on the ports as well: no warning"
every_flow clean
stop
kill -0 "$DPID" 2>/dev/null && fail "the daemon did not stop" || pass "the daemon stops"

section "TERAPLANE_AFPACKET_KERNEL_DROP=1 on the exposed host"
exposed
# The operator has a clsact qdisc of their own on port b, with a filter in it.
innns $R tc qdisc add dev $PB clsact
innns $R tc filter add dev $PB egress pref 7 matchall action pass
start TERAPLANE_AFPACKET_KERNEL_DROP=1
has_cut $PA && has_cut $PB && pass "the ingress drop filter is on both ports" || fail "the filter is missing: $(innns $R tc filter show dev $PA ingress; innns $R tc filter show dev $PB ingress)"
grep -q "no longer receives on the port.*netdev=$PA" "$LASTLOG" && pass "the log says the host no longer receives on $PA" || fail "no log line for the cut on $PA"
grep -q 'configuration warning.*host kernel also receives' "$LASTLOG" && fail "the boot log still warns" || pass "the boot log does not warn"
OUT=$(rc "$SOCK" config validate 2>&1 | flat)
echo "$OUT" | grep -q "warning: interface" && fail "config validate still warns: $OUT" || pass "config validate does not warn"
warm
every_flow clean
[ "$(innns $R tc -s filter show dev $PA ingress | sed -n 's/.*Sent [0-9]* bytes \([0-9]*\) pkt.*/\1/p' | head -1)" -gt 100 ] 2>/dev/null \
  && pass "the filter counted the packets it dropped" || fail "the filter dropped nothing: $(innns $R tc -s filter show dev $PA ingress | tr '\n' ' ')"
innns $R ping -c 5 -i 0.1 -W1 192.0.2.2 >/dev/null 2>&1 && pass "IPv4: the host kernel still reaches a neighbour through the twin" || fail "IPv4: the kernel cannot reach a neighbour through the twin"
innns $R ping -6 -c 5 -i 0.1 -W1 2001:db8:1::2 >/dev/null 2>&1 && pass "IPv6: the host kernel still reaches a neighbour through the twin" || fail "IPv6: the kernel cannot reach a neighbour through the twin"

section "The filter follows the configuration"
conf ""
rc "$SOCK" config load "$CONF" >/dev/null 2>&1
OUT=$(rc "$SOCK" commit -comment "no twin on a" 2>&1 | flat)
expect_eventually "linux-cp removed from $PA: its filter is removed" 10 sh -c "! ip netns exec $R tc filter show dev $PA ingress | grep -q matchall"
has_clsact $PA && fail "the clsact qdisc Teraplane made on $PA is still there" || pass "and the qdisc Teraplane made with it"
has_cut $PB && pass "$PB keeps its filter" || fail "$PB lost its filter: $OUT"
conf "linux-cp on;"
rc "$SOCK" config load "$CONF" >/dev/null 2>&1
OUT=$(rc "$SOCK" commit -comment "twin on a again" 2>&1 | flat)
expect_eventually "linux-cp back on $PA: the filter is back" 10 has_cut $PA
wait_for 8 ip -n $R link show lcp-$PA
warm
every_flow clean

section "Stopping gives the ports back"
kill -0 "$DPID" 2>/dev/null && pass "the daemon is running" || fail "the daemon exited"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
stop
has_cut $PA || has_cut $PB && fail "a filter is left after a clean stop" || pass "a clean stop removes both filters"
has_clsact $PA && fail "the qdisc on $PA is left after a clean stop" || pass "and the qdisc it made on $PA"
innns $R tc filter show dev $PB egress | grep -q 'pref 7 matchall' && pass "the operator's qdisc and filter on $PB are untouched" || fail "the operator's filter on $PB is gone: $(innns $R tc qdisc show dev $PB)"

section "A killed run's filter"
start TERAPLANE_AFPACKET_KERNEL_DROP=1
has_cut $PA && pass "the filter is on" || fail "no filter"
stop KILL
has_cut $PA && has_cut $PB && pass "kill -9 leaves the filters behind" || fail "the filters are gone after kill -9; the lab expected a leftover to clean"
start
has_cut $PA || has_cut $PB && fail "the next run, without the knob, kept the leftover filter" || pass "the next run, without the knob, removes them"
has_clsact $PA && fail "the leftover qdisc on $PA is still there" || pass "and the leftover qdisc on $PA"
innns $R tc filter show dev $PB egress | grep -q 'pref 7 matchall' && pass "the operator's qdisc and filter on $PB are still untouched" || fail "the operator's filter on $PB is gone"
grep -q "removed the kernel drop filter an earlier run left.*netdev=$PA" "$LASTLOG" && pass "the log says it removed a leftover" || fail "no log line for the leftover"
grep 'configuration warning' "$LASTLOG" | grep -q "interface $PA:" && pass "and the warning is back" || fail "no warning after the filter was removed"
stop
finish
