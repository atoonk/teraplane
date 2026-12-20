#!/usr/bin/env bash
# 554 - A floating static route against eBGP: its backup group stands in when
# its primary cannot be reached, competes with eBGP at the backup's distance,
# and `redistribute static` announces it only while it is the route.
#
#   [client 10.9.0.2] -- e554c 10.9.0.1/24
#                        Teraplane  e554a (bridge bd, irb.10 10.0.0.1/24) -- eth0 10.0.0.2/24 [peer p,
#                                   e554b 10.0.1.1/24 ----------------------- eth1 10.0.1.2/24  lo 203.0.113.1]
#                                   e554g 10.0.2.1/24 ----------------------- eth0 10.0.2.2/24 [BIRD q, AS 65010,
#                                                                                               lo 203.0.113.1]
#   route 203.0.113.0/24 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
#
# What it holds Teraplane to:
#   - the primary (on irb.10) usable: the route goes out irb.10 at distance 1,
#     and q is sent 203.0.113.0/24;
#   - q announcing 203.0.113.0/24 too (eBGP, 20): the primary still wins;
#   - irb.10 unbound by a commit (its interface gone from the dataplane): the
#     backup (30) loses to eBGP (20): traffic goes to q, and q is no longer
#     sent the prefix;
#   - q withdrawing: the backup is the route, out e554b, and q is sent the
#     prefix again;
#   - irb.10 bound again: the primary is the route again.
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e554
SOCK="$RUNDIR/$T.sock"
P=203.0.113.0/24
DST=203.0.113.1

section "Topology"
nsadd $T-c
nsadd $T-p
nsadd $T-q
vlink ${T}c $T-c eth0
vlink ${T}a $T-p eth0
vlink ${T}b $T-p eth1
vlink ${T}g $T-q eth0
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip route add default via 10.9.0.1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
innns $T-p ip addr add $DST/32 dev lo
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1 # answers leave by eth1, whichever link the pings came in on
innns $T-q ip addr add 10.0.2.2/24 dev eth0
innns $T-q ip addr add $DST/32 dev lo
innns $T-q ip route add 10.9.0.0/24 via 10.0.2.1
# A counter of the pings that come in on each link.
for x in "$T-p eth0" "$T-p eth1" "$T-q eth0"; do
	set -- $x
	innns "$1" tc qdisc add dev "$2" ingress
	innns "$1" tc filter add dev "$2" ingress protocol ip u32 match ip protocol 1 0xff match ip dst $DST/32 action ok
done
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; }
    ${T}a { driver afpacket; bridge-domain bd; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
    ${T}g { driver afpacket; address 10.0.2.1/24; }
    irb { unit 10 { address 10.0.0.1/24; } }
}
bridge-domains { bd { l3-interface irb.10; mac 02:00:00:55:30:01; } }
routing {
    table main {
        route $P { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
    }
    bgp {
        local-as 65001;
        router-id 10.0.2.1;
        redistribute static;
        filter all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.2.2 { peer-as 65010; import all; export all; }
    }
}
EOF
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.2.2;
log stderr all;
protocol device { }
protocol static announce {
    disabled;
    ipv4;
    route $P via 10.0.2.2;
}
protocol bgp teraplane {
    local 10.0.2.2 as 65010;
    neighbor 10.0.2.1 as 65001;
    ipv4 { import all; export where proto = "announce"; };
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-q bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 &
_PIDS+=($!)
BIRDC() { innns $T-q birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }

# fib_via <next-hop>: the prefix is installed through that next hop
fib_via() {
	local o
	o=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^${P//./\\.} ") || return 1
	grep -E " ${1//./\\.}( |,|\$)" <<<"$o" >/dev/null
}
# rib_static: "<distance> <next-hop> <status>" of the static candidate
rib_static() {
	rc "$SOCK" -json show rib 2>/dev/null | python3 -c '
import json, sys
for e in json.load(sys.stdin) or []:
    if e["prefix"] == sys.argv[1] and e["source"] == "static":
        print(e["distance"], e.get("nextHop", ""), e["status"])' $P
}
# rib_has_bgp: the RIB holds q's eBGP route for the prefix
rib_has_bgp() { local o; o=$(rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'); grep -E "^${P//./\\.} +bgp " <<<"$o" >/dev/null; }
# q_state: present | absent | error -- whether q has been sent the prefix by
# Teraplane. Only a query that worked can say absent: a failed one is an error,
# never a withdrawal.
q_state() {
	local o
	o=$(BIRDC show route $P protocol teraplane) || { echo error; return; }
	grep -q "BIRD .* ready" <<<"$o" || { echo error; return; }
	grep -F "$P" <<<"$o" >/dev/null && echo present || echo absent
}
q_has() { [ "$(q_state)" = present ]; }
q_lacks() { [ "$(q_state)" = absent ]; }
established() { local o; o=$(rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'); grep -iE "10\.0\.2\.2.*ESTABLISHED" <<<"$o" >/dev/null; }
icmp_on() { innns "$1" tc -s filter show dev "$2" ingress | awk '/Sent/ { print $4; f = 1; exit } END { if (!f) print 0 }'; }
# pings_to "<ns> <dev>" "<what>": the client reaches $DST, every ping by that link
pings_to() {
	local before=() after=() i=0 want=-1 x
	for x in "$T-p eth0" "$T-p eth1" "$T-q eth0"; do before+=("$(icmp_on $x)"); done
	expect_ping "$2: the client reaches $DST" $T-c $DST
	for x in "$T-p eth0" "$T-p eth1" "$T-q eth0"; do
		after+=("$(icmp_on $x)")
		[ "$x" = "$1" ] && want=$i
		i=$((i + 1))
	done
	local ok=1 got="" d
	for i in 0 1 2; do
		d=$((after[i] - before[i]))
		got+=" $d"
		if [ "$i" -eq "$want" ]; then [ "$d" -gt 0 ] || ok=0; else [ "$d" -eq 0 ] || ok=0; fi
	done
	[ "$ok" = 1 ] && pass "$2: the pings arrive by $1 only" || fail "$2: pings per link (p eth0, p eth1, q eth0):$got, want all by $1"
}

section "the primary usable: the route is the primary, and q is sent it"
expect_eventually "the BGP session is established" 30 established
expect_eventually "$P via 10.0.0.2" 10 fib_via 10.0.0.2
[ "$(rib_static)" = "1 10.0.0.2 active" ] && pass "show rib: static at 1 via 10.0.0.2" || fail "show rib: '$(rib_static)'"
pings_to "$T-p eth0" "primary"
expect_eventually "q is sent $P" 15 q_has

section "q announces $P (eBGP 20): the primary (1) still wins"
BIRDC enable announce >/dev/null
expect_eventually "the eBGP route reaches the RIB" 15 rib_has_bgp
# The announcement follows the RIB asynchronously: give a wrong withdrawal the
# time to happen before checking that none did.
sleep 3
fib_via 10.0.0.2 && pass "$P still via 10.0.0.2" || fail "$P moved off the primary"
q_has && pass "q is still sent $P" || fail "q is no longer sent $P"

section "irb.10 unbound: the backup (30) loses to eBGP (20)"
expect_ok "unbind irb.10" rc "$SOCK" delete bridge-domains bd l3-interface
expect_ok "commit" rc "$SOCK" commit
expect_eventually "$P via q (10.0.2.2)" 10 fib_via 10.0.2.2
rs=$(rib_static)
case "$rs" in "30 10.0.1.2 shadowed") pass "show rib: static at 30 via 10.0.1.2, shadowed" ;; *) fail "show rib: '$rs'" ;; esac
pings_to "$T-q eth0" "eBGP"
expect_eventually "q is no longer sent $P" 15 q_lacks

section "q withdraws: the backup is the route, and q is sent it again"
BIRDC disable announce >/dev/null
expect_eventually "$P via 10.0.1.2" 10 fib_via 10.0.1.2
[ "$(rib_static)" = "30 10.0.1.2 active" ] && pass "show rib: static at 30 via 10.0.1.2" || fail "show rib: '$(rib_static)'"
pings_to "$T-p eth1" "backup"
expect_eventually "q is sent $P again" 15 q_has

section "irb.10 bound again: the primary is the route again"
expect_ok "bind irb.10" rc "$SOCK" set bridge-domains bd l3-interface irb.10
expect_ok "commit" rc "$SOCK" commit
expect_eventually "$P via 10.0.0.2" 10 fib_via 10.0.0.2
[ "$(rib_static)" = "1 10.0.0.2 active" ] && pass "show rib: static at 1 via 10.0.0.2" || fail "show rib: '$(rib_static)'"
pings_to "$T-p eth0" "primary again"
q_has && pass "q is sent $P" || fail "q is not sent $P"

if [ "$FAIL" -gt 0 ]; then
	rc "$SOCK" show rib 2>&1 | sed 's/^/    rib: /'
	rc "$SOCK" show routes 2>&1 | sed 's/^/    fib: /'
	BIRDC show route all | sed 's/^/    q: /'
	tail -20 "$RUNDIR/bird.log" | sed 's/^/    bird: /'
fi
finish
