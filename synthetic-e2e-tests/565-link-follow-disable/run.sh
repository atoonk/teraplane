#!/usr/bin/env bash
# 565 - `link-follow disable;` on a port: routing ignores its link, live.
#
#        Teraplane  e565a 10.0.0.1/24 2001:db8::1/64 link-follow disable -- eth0 [peer p]
#                     vlan 100: 10.100.0.1/24
#                   e565b 10.0.1.1/24 (follows its link)                  -- eth1
#
#   198.18.5.0/24 { next-hop 10.0.0.2; }   through A
#   198.18.6.0/24 { next-hop 10.0.1.2; }   through B
#
# Both peer links go down. B's subnet and route leave the table (the link is
# followed, so the lab is not passing because nothing is). A's subnet, its
# VLAN unit's and the route through A stay, while `show interfaces` still
# reads A's link as down. `delete interfaces A link-follow` committed live
# (no port restart in the plan) withdraws them while A is down, and
# `set interfaces A link-follow disable` brings them back.
source "$(dirname "$0")/../lib/common.sh"
T=e565
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-3}
SA=198.18.5.0/24 SB=198.18.6.0/24

section "Topology"
nsadd $T-p
vlink ${T}a $T-p eth0; vlink ${T}b $T-p eth1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
cat >"$RUNDIR/teraplane.conf" <<EOC
system { hostname $T; }
interfaces {
    ${T}a {
        driver afpacket;
        address 10.0.0.1/24;
        address 2001:db8::1/64;
        link-follow disable;
        vlan 100 { address 10.100.0.1/24; }
    }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main {
        route $SA { next-hop 10.0.0.2; }
        route $SB { next-hop 10.0.1.2; }
    }
}
EOC
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start (does link-follow disable parse?)"; finish; exit 1; }

routes() { rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes >/dev/null && [ -n "$(routes)" ] || { fail "show routes does not answer"; finish; exit 1; }
fib_has() { local o; o=$(routes) && [ -n "$o" ] || return 1; grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
fib_lacks() { local o; o=$(routes) && [ -n "$o" ] || return 1; ! grep -E "^${1//./\\.} " <<<"$o" >/dev/null; }
# a_present: every route that hangs on A is in the table; a_absent: none is
a_present() { fib_has 10.0.0.0/24 && fib_has 2001:db8::/64 && fib_has 10.100.0.0/24 && fib_has $SA; }
a_absent() { fib_lacks 10.0.0.0/24 && fib_lacks 2001:db8::/64 && fib_lacks 10.100.0.0/24 && fib_lacks $SA; }
# link_of <if>: the LINK of an interface as the API reports it
link_of() { rc "$SOCK" -json show interfaces 2>/dev/null | python3 -c 'import json,sys; print(next((i.get("link","") for i in json.load(sys.stdin) if i["name"]==sys.argv[1]),""))' "$1"; }
link_is() { [ "$(link_of "$1")" = "$2" ]; }
commit_ok() { # <what> : commit the candidate, which must apply
	local out; out=$(rc "$SOCK" commit -comment "$1" 2>&1)
	case "$out" in *"omplete"*|*"ommitted"*) pass "$1: committed";; *) fail "$1: commit rejected: $(echo "$out" | head -2 | tr '\n' ' ')";; esac
}
# plan_live <what>: the pending plan names link-follow and restarts no port
plan_live() {
	local d; d=$(rc "$SOCK" show diff 2>&1)
	grep -q "link-follow" <<<"$d" && pass "$1: the plan names link-follow" || fail "$1: the plan does not name link-follow: $(echo "$d" | tr '\n' ' ')"
	grep -qi "restart" <<<"$d" && fail "$1: the plan restarts a port: $(echo "$d" | tr '\n' ' ')" || pass "$1: the plan restarts no port"
}

section "both links up"
expect_eventually "A's routes are in the table" $LINK_BOUND_S a_present
expect_eventually "B's routes are in the table" $LINK_BOUND_S fib_has $SB

section "both peer links down"
innns $T-p ip link set eth0 down
innns $T-p ip link set eth1 down
expect_eventually "B follows its link: $SB left the table" $LINK_BOUND_S fib_lacks $SB
expect_eventually "B follows its link: 10.0.1.0/24 left the table" $LINK_BOUND_S fib_lacks 10.0.1.0/24
expect_eventually "A's link reads down" $LINK_BOUND_S link_is ${T}a down
sleep 2 # longer than the up hold and a sync: what is still there is kept
a_present && pass "A (link-follow disabled) keeps its subnets, its VLAN unit's and $SA" || fail "A's routes left the table with link-follow disabled: $(routes | tr '\n' ' ')"

section "link-follow enabled on A while its link is down (live commit)"
rc "$SOCK" delete interfaces ${T}a link-follow >/dev/null 2>&1
plan_live "enable"
commit_ok "enable link-follow"
expect_eventually "A's routes left the table" $LINK_BOUND_S a_absent

section "link-follow disabled again (live commit)"
rc "$SOCK" set interfaces ${T}a link-follow disable >/dev/null 2>&1
plan_live "disable"
commit_ok "disable link-follow"
expect_eventually "A's routes are back with its link still down" $LINK_BOUND_S a_present
link_is ${T}a down && pass "A's link is still reported down" || fail "A's link reads $(link_of ${T}a), want down"

section "links back"
innns $T-p ip link set eth0 up
innns $T-p ip link set eth1 up
expect_eventually "B's route is back" $((LINK_BOUND_S + 2)) fib_has $SB
a_present && pass "A's routes are in the table" || fail "A's routes missing"

section "operator view: a flap of A with link-follow on"
rc "$SOCK" delete interfaces ${T}a link-follow >/dev/null 2>&1
commit_ok "enable link-follow again"
ifrow() { rc "$SOCK" show interfaces 2>/dev/null | awk -v n="$1" '$1 == n'; }
innns $T-p ip link set eth0 down
expect_eventually "A's subnet left the table" $LINK_BOUND_S fib_lacks 10.0.0.0/24
row=$(ifrow ${T}a)
grep -q "down(carrier)" <<<"$row" && pass "show interfaces: A is down(carrier)" || fail "show interfaces row: $row"
innns $T-p ip link set eth0 up
hold_row() { ifrow ${T}a | grep -q "up(hold-up:[0-9.]*s"; }
expect_eventually "show interfaces: A is up and holding" $LINK_BOUND_S hold_row
echo "    sample during the hold:"; rc "$SOCK" show interfaces ${T}a 2>/dev/null | sed 's/^/      /'
expect_eventually "A's subnet is back after the hold" $((LINK_BOUND_S + 20)) fib_has 10.0.0.0/24
j=$(rc "$SOCK" -json show interfaces 2>/dev/null)
flaps=$(python3 -c 'import json,sys; print(next((i.get("flaps",0) for i in json.load(sys.stdin) if i["name"]==sys.argv[1]),0))' ${T}a <<<"$j")
[ "${flaps:-0}" -ge 2 ] && pass "the API counts the flaps ($flaps)" || fail "flaps $flaps, want at least 2"
python3 -c 'import json,sys; r=next(i for i in json.load(sys.stdin) if i["name"]==sys.argv[1]); sys.exit(0 if r.get("lastFlap") else 1)' ${T}a <<<"$j" \
	&& pass "the API has lastFlap" || fail "no lastFlap"
ev=$(timeout 2 "$TERACTL" -socket "$SOCK" events -filter route 2>/dev/null)
grep -q "connected (link ${T}a)" <<<"$ev" && pass "events: a route event names the link and the interface" || fail "no route event naming ${T}a: $(echo "$ev" | tail -5 | tr '\n' ' ')"
grep -q "del main 10.0.0.0/24 (connected ${T}a)" <<<"$ev" && pass "events: the connected withdrawal is listed" || fail "no connected withdrawal in the events"
grep -q "add main 10.0.0.0/24 dev ${T}a (connected)" <<<"$ev" && pass "events: the connected network's return is listed" || fail "no connected return in the events"
logged() { grep "routing eligibility changed" "$SOCK.log" | grep "interface=${T}a" | grep -q "eligible=$1"; }
expect_eventually "the log has A's loss" 2 logged false
expect_eventually "the log has A's return" 2 logged true
echo "    log:"; grep "routing eligibility changed" "$SOCK.log" | tail -4 | sed 's/^/      /'
echo "    route events:"; grep -A3 "route " <<<"$ev" | tail -12 | sed 's/^/      /'

section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
