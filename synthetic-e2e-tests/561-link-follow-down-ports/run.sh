#!/usr/bin/env bash
# 561 - A port whose link is down opens, at boot and in a port restart, and
# costs nothing while it stays down.
#
#   [client 10.56.9.2] -- e561c (afpacket)
#        Teraplane  e561a 10.56.0.1/24 (afpacket, linux-cp)  -- eth0 [peer a 10.56.0.2]
#                   e561b 10.56.1.1/24 (afxdp generic)       -- eth0 [peer b 10.56.1.2]
#                   e561d 10.56.3.1/24 (afpacket, by commit) -- eth0 [peer d 10.56.3.2]
#
# A port that is down is not eligible and the link monitor follows it; it is
# not a reason to refuse it. Packetio's AF_PACKET backend refused to open a
# down interface, so a daemon with a port set down did not start, and a commit
# that restarted the ports while one was down failed and could not restore the
# old config either: "port restart failed AND restore failed", the dataplane
# gone. And the kernel leaves ENETDOWN on the socket of an interface set down,
# which the workers' waits took for readiness: a core spun for as long as the
# link stayed down.
#
#   a. boot with A set down (our end): the daemon starts, A is not eligible,
#      its linux-cp twin is up with no carrier, B forwards. A set up: eligible
#      again, the twin has carrier, the client reaches peer a through A.
#   b. A set down again, then a commit that adds port D (a port restart): the
#      commit succeeds, the daemon answers, B and D forward, A is still not
#      eligible, and comes back when set up.
#   c. the same with A's carrier gone instead (the peer's end down), and a
#      commit that takes D away again.
#   d. the daemon's CPU while A is set down, over 3 s from /proc/<pid>/stat:
#      under CPU_BOUND_PCT of one core (it was a whole core).
source "$(dirname "$0")/../lib/common.sh"
T=e561
SOCK="$RUNDIR/$T.sock"
CPU_BOUND_PCT=${CPU_BOUND_PCT:-20}
TW=lcp561a

section "Topology (our end of A is set down before the daemon starts)"
nsadd $T-c; nsadd $T-a; nsadd $T-b; nsadd $T-d
vlink ${T}c $T-c eth0; vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}d $T-d eth0
innns $T-c ip addr add 10.56.9.2/24 dev eth0
innns $T-c ip route add default via 10.56.9.1
for x in a:0 b:1 d:3; do
	ns=${x%%:*} n=${x##*:}
	innns $T-$ns ip addr add 10.56.$n.2/24 dev eth0
	innns $T-$ns ip route add 10.56.9.0/24 via 10.56.$n.1
done
innns $T-a sysctl -qw net.ipv6.conf.eth0.keep_addr_on_down=1
sysctl -qw net.ipv6.conf.${T}a.keep_addr_on_down=1
ip link set ${T}a down
mkconf() { # <extra interface>
	cat <<EOC
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.56.9.1/24; }
    ${T}a { driver afpacket; address 10.56.0.1/24; linux-cp { host-if $TW; } }
    ${T}b { driver afxdp; generic; address 10.56.1.1/24; }
    $1
}
routing { table main { } }
EOC
}
mkconf "" >"$RUNDIR/teraplane.conf"

iff() { api "$SOCK" "http://x/v1/state/interfaces/$1" | python3 -c "import sys,json; print(json.load(sys.stdin)['result'].get('$2',''))" 2>/dev/null; }
elig_is() { [ "$(iff "$1" eligible)" = "$2" ]; }
answers() { rc "$SOCK" show interfaces >/dev/null 2>&1; }
reach() { innns $T-c ping -c1 -W1 "$1" >/dev/null 2>&1; }
flags() { ip -o link show "$1" 2>/dev/null | sed -n 's/.*<\([^>]*\)>.*/\1/p'; }
no_carrier() { flags "$1" | grep -q "NO-CARRIER"; }
has_carrier() { flags "$1" | grep -q "LOWER_UP"; }
# up_again <what>: A comes back eligible and carries the client's ping
up_again() {
	expect_eventually "$1: ${T}a is eligible again" 6 elig_is ${T}a True
	expect_eventually "$1: the client reaches peer a through ${T}a" 5 reach 10.56.0.2
}
# others_forward <what>: B (and D when it is there) carry the client's ping
others_forward() {
	expect_eventually "$1: the client reaches peer b through ${T}b" 5 reach 10.56.1.2
	[ -n "${2:-}" ] && expect_eventually "$1: the client reaches peer d through ${T}d" 5 reach 10.56.3.2
}
# restart_commit <what> <set args...|-> : stage the change, check the plan says port restart, commit
restart_commit() {
	local what=$1 o
	shift
	rc "$SOCK" "$@" >/dev/null 2>&1
	if o=$(rc "$SOCK" show diff 2>&1) && grep -qi "port restart" <<<"$o"; then pass "$what: the plan names a port restart"
	else fail "$what: the plan names no port restart: $(tail -3 <<<"$o" | tr '\n' ' ' | cut -c1-160)"; fi
	if o=$(rc "$SOCK" commit 2>&1); then pass "$what: committed"
	else fail "$what: the commit failed: $(head -2 <<<"$o" | tr '\n' ' ' | cut -c1-200)"; rc "$SOCK" discard >/dev/null 2>&1; fi
	answers && pass "$what: the daemon answers" || fail "$what: the daemon does not answer"
	if grep -qE "restore failed|could not be restored" "$LASTLOG"; then fail "$what: the log says the dataplane is down"; fi
}

section "a. boot with ${T}a set down"
if start_teraplane "$RUNDIR/teraplane.conf" "$SOCK"; then
	pass "the daemon starts with ${T}a set down"
else
	fail "the daemon does not start with ${T}a set down: $(grep -m1 -i "start dataplane" "$LASTLOG" | cut -c1-200)"
	# Go on with A up, so the other checks still say something.
	ip link set ${T}a up
	start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start with ${T}a up"; finish; exit 1; }
	ip link set ${T}a down
fi
PID=$LASTPID
expect_eventually "${T}a is not eligible" 3 elig_is ${T}a False
[ "$(iff ${T}a link)" = down ] && pass "${T}a reads link down (linkReason $(iff ${T}a linkReason))" || fail "${T}a reads link '$(iff ${T}a link)'"
expect_eventually "the twin $TW exists" 5 ip link show $TW
if flags $TW | grep -qw UP && no_carrier $TW; then pass "$TW is up with no carrier: <$(flags $TW)>"
else fail "$TW: <$(flags $TW)>, want UP and NO-CARRIER"; fi
others_forward "boot"
ip link set ${T}a up
up_again "set up"
expect_eventually "$TW has its carrier" 3 has_carrier $TW

section "d. the daemon's CPU while ${T}a is set down"
ip link set ${T}a down
expect_eventually "${T}a is not eligible" 3 elig_is ${T}a False
sleep 0.5
hz=$(getconf CLK_TCK)
ticks() { awk '{print $14 + $15}' /proc/$PID/stat; }
t0=$(ticks); sleep 3; t1=$(ticks)
pct=$(( (t1 - t0) * 100 / (3 * hz) ))
[ "$pct" -lt "$CPU_BOUND_PCT" ] && pass "${pct}% of a core over 3 s with ${T}a down (bound ${CPU_BOUND_PCT}%)" ||
	fail "${pct}% of a core over 3 s with ${T}a down (bound ${CPU_BOUND_PCT}%): a wait spins"

section "b. a port restart (port D added) while ${T}a is set down"
rc "$SOCK" set interfaces ${T}d driver afpacket >/dev/null 2>&1
restart_commit "add ${T}d" set interfaces ${T}d address 10.56.3.1/24
others_forward "after the restart" d
elig_is ${T}a False && pass "${T}a is still not eligible" || fail "${T}a eligible reads '$(iff ${T}a eligible)'"
ip link set ${T}a up
up_again "set up after the restart"

section "c. a port restart (port D taken away) while ${T}a has no carrier"
innns $T-a ip link set eth0 down
expect_eventually "${T}a is not eligible without carrier" 3 elig_is ${T}a False
expect_eventually "$TW loses its carrier" 3 no_carrier $TW
restart_commit "remove ${T}d" delete interfaces ${T}d
others_forward "after the restart"
elig_is ${T}a False && pass "${T}a is still not eligible" || fail "${T}a eligible reads '$(iff ${T}a eligible)'"
t0=$(ticks); sleep 3; t1=$(ticks)
pct=$(( (t1 - t0) * 100 / (3 * hz) ))
[ "$pct" -lt "$CPU_BOUND_PCT" ] && pass "${pct}% of a core over 3 s with ${T}a's carrier gone" ||
	fail "${pct}% of a core over 3 s with ${T}a's carrier gone (bound ${CPU_BOUND_PCT}%)"
innns $T-a ip link set eth0 up
# Linux flushes the peer's routes through eth0 when it is set down; the way
# back to the client is put back, or this would test the peer, not the router.
innns $T-a ip route replace 10.56.9.0/24 via 10.56.0.1
up_again "carrier back"
expect_eventually "$TW has its carrier again" 3 has_carrier $TW

section "sanity"
if grep -qE "^panic|^goroutine [0-9]+ " "$LASTLOG"; then fail "the daemon log has a panic or a stack"; else pass "no panic or stack in the daemon log"; fi
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"
fi
finish
