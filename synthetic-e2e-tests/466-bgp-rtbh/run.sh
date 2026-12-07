#!/usr/bin/env bash
# 466 - remote-triggered blackhole. The usual recipe: the router carries a
# discard route for one agreed address (192.0.2.1), and a BGP peer drops traffic
# to a victim by announcing the victim's /32 with that address as its next hop.
# A route whose next hop lies inside a discard route is installed as a discard.
#
# Proven with packets: the /24 forwards, the announced /32 is dropped and
# counted as discard-route while its neighbours in the /24 keep forwarding, the
# withdrawal restores it. Then the dependency itself is edited: with the /32
# still announced, removing the discard by commit leaves the /32 unresolved
# (traffic follows the /24 again), and putting it back drops it again.
#
#   peer 10.0.0.10 (AS 65010, hosts 203.0.113.1 and .2)  --e466i 10.0.0.1  teraplane
#   client 10.0.2.10                                      --e466k 10.0.2.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e466
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0
innns $T-p ip addr add 10.0.0.10/24 dev eth0
innns $T-p ip addr add 203.0.113.1/32 dev eth0
innns $T-p ip addr add 203.0.113.2/32 dev eth0
innns $T-p ip route add default via 10.0.0.1
nsadd $T-c; vlink ${T}k $T-c eth0
innns $T-c ip addr add 10.0.2.10/24 dev eth0
innns $T-c ip route add default via 10.0.2.1

apply() { # <with-discard>
	local disc=""
	[ -n "$1" ] && disc="        route 192.0.2.1/32 { discard; }"
	cat >"$RUNDIR/teraplane.conf" <<EOF2
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}k { driver afpacket; address 10.0.2.1/24; }
}
routing {
    table main {
$disc
    }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65010; import accept-all; }
    }
}
EOF2
}

# The victim's /32 lives in its own static protocol so it can be announced and
# withdrawn without touching the /24; the export filter gives it the blackhole
# next hop.
cat >"$RUNDIR/bird.conf" <<EOF2
router id 10.0.0.10;
protocol device { }
protocol static net24 { ipv4; route 203.0.113.0/24 blackhole; }
protocol static rtbh { disabled; ipv4; route 203.0.113.1/32 blackhole; }
protocol bgp teraplane {
    local as 65010; neighbor 10.0.0.1 as 65001;
    ipv4 {
        import all;
        export filter {
            if source != RTS_STATIC then reject;
            if net = 203.0.113.1/32 then bgp_next_hop = 192.0.2.1;
            accept;
        };
    };
}
EOF2

apply with-discard
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
for pair in "p 10.0.0.1" "c 10.0.2.1"; do set -- $pair; innns $T-$1 ping -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDC() { innns $T-p birdc -s "$RUNDIR/bird.ctl" "$@" >/dev/null 2>&1; }

strip() { sed 's/\x1b\[[0-9;]*m//g'; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | strip; }
rib() { rc "$SOCK" show rib 2>/dev/null | strip; }
row() { rib | grep -E "^203\.0\.113\.1/32[[:space:]]+bgp[[:space:]]"; }
# wait_row <present|absent> : the /32 candidate, polled for 10 s
wait_row() {
	local i
	for i in $(seq 1 40); do
		if [ "$1" = present ]; then row >/dev/null && return 0; else row >/dev/null || return 0; fi
		sleep 0.25
	done
	return 1
}
reload() { apply "$1"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1 && rc "$SOCK" commit -comment "$2" >/dev/null 2>&1 || fail "commit ($2) refused"; sleep 1; }
discards() { rc "$SOCK" show counters 2>/dev/null | strip | awk '$1 == "drop" && $2 == "discard-route" { print $3; f = 1 } END { if (!f) print 0 }'; }
route_is() { # <desc> <ip> <pattern>
	local out; out=$(rc "$SOCK" show route "$2" 2>&1 | strip)
	if [ -z "$out" ]; then fail "$1 (show route $2 printed nothing)"; return; fi
	if printf '%s' "$out" | grep -qE "$3"; then pass "$1"; else fail "$1 (want /$3/ in: $(printf '%s' "$out" | tr '\n' ' '))"; fi
}

section "session establishes, the /24 forwards"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "the /24 is received" || { fail "eBGP route not received"; rib | sed 's/^/  /'; finish; exit 1; }
expect_ping "client reaches the victim 203.0.113.1"    $T-c 203.0.113.1
expect_ping "client reaches its neighbour 203.0.113.2" $T-c 203.0.113.2
expect_show "the discard for the blackhole address is installed" "$SOCK" "discard" -- show route 192.0.2.1

section "the peer announces the victim's /32 with the blackhole next hop"
before=$(discards)
BIRDC enable rtbh
wait_row present && pass "the /32 is received" || { fail "the /32 never arrived"; rib | sed 's/^/  /'; finish; exit 1; }
row | grep -q "active" && pass "the /32 is active" || fail "the /32 is not active: $(row)"
row | grep -q "discard" && pass "show rib shows it as a discard" || fail "show rib does not say discard: $(row)"
row | grep -q "192\.0\.2\.1/32" && pass "show rib names the discard route it resolved into" || fail "no reason on the row: $(row)"
route_is      "show route explains the drop"            203.0.113.1 "discard"
expect_noping "the victim is blackholed"                $T-c 203.0.113.1
after=$(discards)
[ "$after" -gt "$before" ] && pass "the drops are counted as discard-route ($before -> $after)" \
	|| fail "discard-route did not move ($before -> $after)"
expect_ping   "its neighbour in the /24 still forwards" $T-c 203.0.113.2

section "the withdrawal restores the victim"
BIRDC disable rtbh
wait_row absent && pass "the /32 is withdrawn" || fail "the /32 is still in the RIB: $(row)"
expect_ping "client reaches the victim again" $T-c 203.0.113.1

section "the discard route removed by commit while the /32 is announced"
BIRDC enable rtbh
wait_row present || fail "the /32 never arrived"
expect_noping "the victim is blackholed" $T-c 203.0.113.1
reload "" no-discard
row | grep -q "active" && fail "the /32 is still active with nothing to resolve into: $(row)" || pass "the /32 is no longer active"
expect_ping "the victim follows the /24 again" $T-c 203.0.113.1

section "the discard route put back by commit"
reload with-discard discard-back
row | grep -q "active" && pass "the /32 is active again" || fail "the /32 did not come back: $(row)"
expect_noping "the victim is blackholed again"          $T-c 203.0.113.1
expect_ping   "its neighbour in the /24 still forwards" $T-c 203.0.113.2

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
