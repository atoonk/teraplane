#!/usr/bin/env bash
# 27 — commit confirmed (a dead-man's switch for risky changes). `commit -confirm
# <d>` applies the candidate but auto-rolls-back after <d> unless a `confirm`
# arrives first. Validates: (A) an unconfirmed commit reverts on its own; (B)
# `confirm` makes it permanent; (C) status surfaces the pending deadline; (D)
# on a router that booted on a configuration a commit refuses, the unconfirmed
# repair goes back to that configuration.
source "$(dirname "$0")/../lib/common.sh"
T=e27
SOCK="$RUNDIR/$T.sock"
STATE="$RUNDIR/state"; mkdir -p "$STATE"

section "Start with a base config (state dir enabled)"
for d in ${T}a ${T}b; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.1.0.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$STATE" || { fail "teraplane start"; finish; exit 1; }

section "A. an unconfirmed commit auto-rolls-back"
rc "$SOCK" set routing table main route 10.5.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
expect_ok   "commit -confirm 3s applies the candidate" rc "$SOCK" commit -confirm 3s
expect_show "the route is active while confirmation is pending" "$SOCK" "10.5.0.0/24" -- show config
expect_show "status shows a pending confirm / auto-rollback deadline" "$SOCK" "CONFIRM PENDING|confirm|rollback" -- status
info "waiting out the confirm window (auto-rollback) ..."
sleep 5
expect_noshow "the route was auto-rolled-back (never confirmed)" "$SOCK" "10.5.0.0/24" -- show config
expect_noshow "status no longer shows a pending confirm"         "$SOCK" "CONFIRM PENDING" -- status

section "B. confirm makes a confirmed commit permanent"
rc "$SOCK" set routing table main route 10.6.0.0/24 next-hop 10.1.0.2 >/dev/null 2>&1
expect_ok   "commit -confirm 4s"      rc "$SOCK" commit -confirm 4s
expect_ok   "confirm within the window" rc "$SOCK" confirm
info "waiting past the original deadline ..."
sleep 6
expect_show "the confirmed route is still present (not rolled back)" "$SOCK" "10.6.0.0/24" -- show config
expect_noshow "no pending confirm remains" "$SOCK" "CONFIRM PENDING" -- status
# The panics line is printed only when the counter is not zero: the counters
# have to be an answer before its absence means anything.
if ! ctr=$(rc "$SOCK" show counters 2>/dev/null) || [ -z "$ctr" ]; then fail "show counters did not answer"
elif printf '%s' "$ctr" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

section "D. an unconfirmed repair goes back to the configuration the router booted on"
# A boot starts on a problem confined to one object, with a warning, programs
# the object as it is written, and a commit refuses it. This file has three: a
# masquerade with 65 from (a commit takes 64), a static route whose next hop
# is link-local, and a static neighbor that is link-local. The only commit
# this router takes repairs all three, and -confirm is how that is done from
# far away. Not confirmed, the router is as the boot left it: the rollback is
# checked as the boot checked the file, not by the commit's rules.
SOCK2="$RUNDIR/${T}d.sock"
STATE2="$RUNDIR/state2"; mkdir -p "$STATE2"
CONF2="$RUNDIR/tolerated.conf"
for d in ${T}c ${T}d; do ip link del "$d" 2>/dev/null; ip link add "$d" type dummy 2>/dev/null && ip link set "$d" up; _LINK+=("$d"); done
FROM=""; for i in $(seq 0 64); do FROM+="from 10.200.$i.0/24; "; done
cat >"$CONF2" <<EOF
system { hostname ${T}d; }
interfaces {
    ${T}c { driver afpacket; nat inside; address 10.2.0.1/24; address 2001:db8:2::1/64; }
    ${T}d { driver afpacket; nat outside; address 10.3.0.1/24; }
}
routing {
    neighbor fe80::5 02:00:00:00:00:05;
    table main {
        route 10.7.0.0/24 { next-hop 10.3.0.2; }
        route 2001:db8:99::/48 { next-hop fe80::5; }
    }
}
nat { masquerade m { $FROM to 10.3.0.1; } }
EOF
cp "$CONF2" "$RUNDIR/tolerated.booted"
# said <log> <phrase>: the three problems, each on one line with the phrase, and no fourth
said() {
	local log="$1" phrase="$2" lines what
	lines=$(grep -F "$phrase" "$log") || return 1
	[ "$(printf '%s\n' "$lines" | wc -l)" -eq 3 ] || return 1
	for what in "masquerade m: 65 from" "neighbor fe80::5:" "route 2001:db8:99::/48:"; do
		printf '%s\n' "$lines" | grep -qF "$what" || return 1
	done
}
# refused_for <text> <teractl args...>: the command fails, and says text
refused_for() {
	local want="$1" out; shift
	out=$(rc "$SOCK2" "$@" 2>&1) && return 1
	printf '%s' "$out" | grep -qF "$want"
}
if ! start_teraplane "$CONF2" "$SOCK2" "$STATE2"; then
	fail "the router boots on a configuration with boot-tolerated problems"
else
	LOG2="$LASTLOG"
	if said "$LOG2" "starting anyway"; then pass "the boot warned about the masquerade, the neighbor and the route, and started"
	else fail "the boot's warnings are not the three: $(grep -c "starting anyway" "$LOG2") lines"; fi
	# What the router is after the boot: its configuration and its tables.
	# Without the generation, which a rollback moves on as any commit does,
	# and sorted: the tables are listed in no fixed order.
	# Every answer must be one: a command that fails makes the snapshot fail,
	# so two snapshots are never equal for both being empty.
	booted() {
		local what out
		out=$(rc "$SOCK2" show config) && [ -n "$out" ] || { echo "show config failed" >&2; return 1; }
		printf '%s\n' "$out" | grep -v '^# generation'
		for what in rib routes nat neighbors; do
			out=$(rc "$SOCK2" show "$what") || { echo "show $what failed" >&2; return 1; }
			echo "== $what"; printf '%s\n' "$out" | sort
		done
	}
	if booted >"$RUNDIR/booted.before" 2>"$RUNDIR/booted.err" && grep -q "from 10.200.64.0/24" "$RUNDIR/booted.before"; then
		pass "the router answers for its configuration and tables after the boot"
	else
		fail "no snapshot of the booted router: $(tr '\n' ';' <"$RUNDIR/booted.err")"
	fi
	expect_show "the booted configuration is running, problems included" "$SOCK2" "fe80::5" -- show config

	rc "$SOCK2" set routing table main route 10.8.0.0/24 next-hop 10.3.0.2 >/dev/null 2>&1
	expect_ok "an unrelated change alone is refused for the masquerade still in the candidate" refused_for "65 from, at most 64" commit -confirm 5s
	rc "$SOCK2" delete routing neighbor fe80::5 >/dev/null 2>&1
	rc "$SOCK2" delete routing table main route 2001:db8:99::/48 >/dev/null 2>&1
	rc "$SOCK2" delete nat masquerade m >/dev/null 2>&1
	rc "$SOCK2" set nat masquerade m from 10.200.0.0/16 >/dev/null 2>&1
	rc "$SOCK2" set nat masquerade m to 10.3.0.1 >/dev/null 2>&1
	expect_ok     "commit -confirm 5s of the repair, with the unrelated change, applies" rc "$SOCK2" commit -confirm 5s
	if run=$(rc "$SOCK2" show config 2>/dev/null) && [ -n "$run" ]; then
		if printf '%s' "$run" | grep -qF "from 10.200.0.0/16" && ! printf '%s' "$run" | grep -qF "from 10.200.64.0/24" &&
			! printf '%s' "$run" | grep -qF "fe80::5"; then
			pass "the repair is running: the masquerade has one range, the link-local route and neighbor are gone"
		else fail "the repair is not what runs"; fi
		if printf '%s' "$run" | grep -qF "10.8.0.0/24"; then pass "and the unrelated route with it"; else fail "the unrelated route is not running"; fi
	else
		fail "show config did not answer"
	fi
	if cmp -s "$CONF2" "$RUNDIR/tolerated.booted"; then pass "the config file is the booted one, byte for byte"; else fail "the config file changed before the confirmation"; fi
	info "waiting out the confirm window (auto-rollback) ..."
	sleep 5
	# status has to answer before its lack of a pending confirm means anything.
	gone() { local st; st=$(rc "$SOCK2" status 2>/dev/null) && [ -n "$st" ] && ! printf '%s' "$st" | grep -q "CONFIRM PENDING"; }
	expect_eventually "the confirmation window ended" 20 gone

	if ! booted >"$RUNDIR/booted.after" 2>"$RUNDIR/booted.err"; then
		fail "no snapshot of the router after the rollback: $(tr '\n' ';' <"$RUNDIR/booted.err")"
	elif diff -u "$RUNDIR/booted.before" "$RUNDIR/booted.after" >"$RUNDIR/booted.diff"; then
		pass "the configuration, routes, NAT rules and neighbors are those of the boot"
	else
		fail "the router is not as the boot left it"; sed 's/^/      /' "$RUNDIR/booted.diff" | head -40
	fi
	if grep -q "auto-rollback failed" "$LOG2"; then fail "the log says: auto-rollback failed"; else pass "no 'auto-rollback failed' in the log"; fi
	if st=$(rc "$SOCK2" status 2>/dev/null) && [ -n "$st" ]; then
		if printf '%s' "$st" | grep -q "DEGRADED"; then fail "status shows the router degraded"; else pass "status shows nothing degraded"; fi
	else
		fail "status did not answer"
	fi
	if said "$LOG2" "the rollback restored it as a boot of this configuration starts it"; then
		pass "the rollback said again, of the masquerade, the neighbor and the route, what the boot warned"
	else fail "the rollback's warnings are not the three: $(grep -c "the rollback restored it as a boot" "$LOG2") lines"; fi
	if grep -q "fe80::5" "$CONF2" && [ "$(grep -o "from 10.200" "$CONF2" | wc -l)" -eq 65 ] && ! grep -q "10.8.0.0/24" "$CONF2"; then
		pass "the config file holds the booted configuration"
	else
		fail "the config file does not hold the booted configuration"
	fi
	expect_ok "an ordinary commit is still refused for the masquerade until it is repaired" refused_for "65 from, at most 64" commit
	if ! ctr=$(rc "$SOCK2" show counters 2>/dev/null) || [ -z "$ctr" ]; then fail "show counters did not answer"
	elif printf '%s' "$ctr" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
fi

finish
