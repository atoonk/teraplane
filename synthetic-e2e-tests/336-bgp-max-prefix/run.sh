#!/usr/bin/env bash
# 336 - max-prefix: a peer that sends more than its limit loses the session.
#
# This is the guard that decides whether a customer leaking their full table is
# one session going down or this router falling over. Every other implementation
# has it; the interesting part is what exactly gets counted and when.
#
# The count is the peer's adj-rib-in, BEFORE the import filter, because what a
# leak costs is receiving and holding the routes whether or not a filter would
# have dropped them. So the filter here permits everything: if the limit only
# counted accepted routes, the phase-1 assertion would still pass and the
# feature would be useless against the case it exists for.
#
# Three phases: under the limit stays up, over the limit is torn down with a
# Cease notification, and warn-only keeps the session while saying so.
#
#   BIRD 10.0.0.10 (AS 65010, announces N prefixes) --e336i 10.0.0.1 teraplane
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit "$E2E_SKIP"; }
T=e336
SOCK="$RUNDIR/$T.sock"

section "Topology: a BIRD peer that can be told how much to announce"
nsadd $T-r
vlink ${T}i $T-r eth0
innns $T-r ip addr add 10.0.0.10/24 dev eth0
innns $T-r ip route add default via 10.0.0.1

# teraplane: import permits everything, so only the LIMIT can drop the session.
apply() { # <max-prefix stanza>
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces { ${T}i { driver afpacket; address 10.0.0.1/24; } }
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter any { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import any; $1 }
    }
}
EOF
}

# BIRD announces <n> static /24s.
birdconf() { # <n>
	{
		echo "router id 10.0.0.10;"
		echo "protocol device { }"
		echo "protocol static {"
		echo "    ipv4;"
		for i in $(seq 1 "$1"); do echo "    route 203.0.$i.0/24 blackhole;"; done
		echo "}"
		echo "protocol bgp teraplane { local as 65010; neighbor 10.0.0.1 as 65001;"
		echo "    ipv4 { import all; export where source = RTS_STATIC; }; }"
	} > "$RUNDIR/bird.conf"
}

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
established() { for i in $(seq 1 120); do bgp | grep -qE "ESTABLISHED" && return 0; sleep 0.5; done; return 1; }
# stays_up: the session must remain ESTABLISHED for N seconds, not merely reach it
stays_up() { local end=$(( SECONDS + $1 )); while [ $SECONDS -lt $end ]; do bgp | grep -qE "ESTABLISHED" || return 1; sleep 0.5; done; return 0; }
# goes_down: the SESSION dropped -- and the daemon is still answering, or we are
# just watching a crash and calling it enforcement.
goes_down() {
	for i in $(seq 1 120); do
		local out; out=$(bgp)
		if [ -n "$out" ] && ! echo "$out" | grep -qE "ESTABLISHED"; then return 0; fi
		sleep 0.5
	done
	return 1
}

section "1. under the limit: the session is untouched"
apply "max-prefix 20 threshold 50;"
birdconf 5
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-r ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
established && pass "session ESTABLISHED with 5 prefixes against a limit of 20" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log" | tail -5; finish; exit 1; }
stays_up 5 && pass "session stayed up (a limit that is not exceeded does nothing)" || fail "the session dropped below its limit"
rc "$SOCK" show bgp neighbor 10.0.0.10 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "max-prefix:.*20" \
	&& pass "show bgp neighbor reports the limit" || { fail "the limit is not shown"; rc "$SOCK" show bgp neighbor 10.0.0.10 | sed 's/^/  /'; }

section "2. over the limit: the session is torn down"
# 30 prefixes against a limit of 20. BIRD reloads its own config; teraplane is untouched.
birdconf 30
innns $T-r birdc -s "$RUNDIR/bird.ctl" configure >/dev/null 2>&1
goes_down && pass "session torn down after the peer exceeded 20 prefixes" || { fail "LEAK: the peer blew through its limit and the session is still up"; bgp | sed 's/^/  /'; }
grep -qiE "prefix limit reached|maximum number of prefixes" "$LASTLOG" 2>/dev/null \
	&& pass "the daemon logged the prefix limit as the reason" || { fail "the teardown was not attributed in the log"; tail -5 "$LASTLOG" | sed 's/^/  log: /'; }
rc "$SOCK" show bgp neighbor 10.0.0.10 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qi "exceeded its prefix limit" \
	&& pass "show bgp neighbor says WHY the session is down" || { fail "an IDLE peer does not say it was shut down for its prefix limit"; rc "$SOCK" show bgp neighbor 10.0.0.10 | sed 's/^/  /'; }

# The limit's own line must not read "ok" beside that: the count is zero only
# because the session was torn down.
rc "$SOCK" show bgp neighbor 10.0.0.10 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^max-prefix:" | grep -q "EXCEEDED" \
	&& pass "the max-prefix line says the limit was exceeded, not ok" || { fail "the max-prefix line does not say the limit shut the session down"; rc "$SOCK" show bgp neighbor 10.0.0.10 | grep -i "max-prefix" | sed 's/^/  /'; }

# status is where an operator looks first, and a latched neighbor waits on them.
rc "$SOCK" status 2>/dev/null | grep -E "^DEGRADED" | grep -q "bgp neighbor 10.0.0.10 shut down: it exceeded its prefix limit" \
	&& pass "teractl status lists the neighbor the limit shut down" || { fail "status does not report the latched neighbor"; rc "$SOCK" status | sed 's/^/  /'; }

section "2b. the peer does NOT come back on its own; clear is what recovers it"
# The shutdown is latched: the peer keeps reconnecting and is refused. This is
# the phase the docs used to get wrong -- they promised it would return by itself.
birdconf 5
innns $T-r birdc -s "$RUNDIR/bird.ctl" configure >/dev/null 2>&1
sleep 6
bgp | grep -qE "ESTABLISHED" && fail "the session came back on its own; the latch is not latching" \
	|| pass "still down 6s after the peer dropped to 5 prefixes (the shutdown is latched)"
rc "$SOCK" clear bgp neighbor 10.0.0.10 >/dev/null 2>&1
established && pass "clear bgp neighbor brought it back" || { fail "clear did not recover the peer"; bgp | sed 's/^/  /'; }
rc "$SOCK" status 2>/dev/null | grep -q "bgp neighbor 10.0.0.10 shut down" \
	&& { fail "status still lists the neighbor after the clear"; rc "$SOCK" status | sed 's/^/  /'; } \
	|| pass "the status note is gone once the neighbor is cleared"

section "3. warn-only: the same overrun keeps the session"
# 2b dropped the peer back to 5 prefixes to prove the latch, so put the overrun
# back first -- otherwise this phase asserts "stayed up" about a peer that is
# nowhere near its limit, which would pass with warn-only completely broken.
birdconf 30
innns $T-r birdc -s "$RUNDIR/bird.ctl" configure >/dev/null 2>&1
apply "max-prefix 20 threshold 50 warn-only;"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment warn-only >/dev/null 2>&1
established && pass "session re-established under warn-only" || { fail "no session after the commit"; bgp | sed 's/^/  /'; }
stays_up 8 && pass "session STAYED up with 30 prefixes against a warn-only limit of 20" || fail "warn-only tore the session down; it is meant to report, not enforce"
for i in $(seq 1 40); do rc "$SOCK" show bgp 2>/dev/null | grep -qE "10\.0\.0\.10.*ESTABLISHED.*[[:space:]]30[[:space:]]" && break; sleep 0.25; done
rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "10\.0\.0\.10.*[[:space:]]30[[:space:]]" \
	&& pass "the peer is again sending 30 prefixes (the overrun this phase is about)" \
	|| { fail "the peer is not over its limit, so this phase would prove nothing"; rc "$SOCK" show bgp | sed 's/^/  /'; }
rc "$SOCK" show bgp neighbor 10.0.0.10 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "OVER THE LIMIT" \
	&& pass "show bgp neighbor says the peer is over its limit" || { fail "an exceeded warn-only limit is not reported"; rc "$SOCK" show bgp neighbor 10.0.0.10 | sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
