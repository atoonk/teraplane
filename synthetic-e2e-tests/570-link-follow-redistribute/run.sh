#!/usr/bin/env bash
# 570 - Redistribution follows the link: what `redistribute connected` and
# `redistribute static` announce is what the RIB has, not what the
# configuration lists. A port that loses its carrier withdraws its subnet and
# the static routes through it from BGP, with no commit; the carrier back
# announces them again.
#
#   [x 10.0.0.2] eth0 -- e570a 10.0.0.1/24  Teraplane AS 65001
#                        e570b 10.0.1.1/24 -- eth0 [BIRD 10.0.1.2, AS 65010]
#
#   198.18.5.0/24 { next-hop 10.0.0.2; }               a static route through A
#   198.18.6.0/24 { next-hop 10.0.0.2 distance 30; }   floating, through A
#   198.18.7.0/24 { discard; }                         the aggregate
#   bgp { redistribute connected; redistribute static; neighbor 10.0.1.2 { export accept-all; } }
#
# What it holds Teraplane to:
#   - both links up: BIRD learns 10.0.0.0/24, 10.0.1.0/24 and all three statics;
#   - x's eth0 down (e570a up for the kernel, no carrier): within
#     LINK_BOUND_S BIRD has exactly 10.0.1.0/24 and the discard aggregate
#     (one snapshot of its table), and still 2 s later;
#   - x's eth0 up: through the up hold BIRD keeps exactly what it had
#     (sampled until just before the hold ends); after it, exactly all five
#     again; and its session to us never left Established (the same "since"
#     throughout).
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e570
SOCK="$RUNDIR/$T.sock"
LINK_BOUND_S=${LINK_BOUND_S:-5}
BACK_BOUND_S=${BACK_BOUND_S:-15}
UP_HOLD_S=${UP_HOLD_S:-1}
CA=10.0.0.0/24 CB=10.0.1.0/24 S=198.18.5.0/24 F=198.18.6.0/24 D=198.18.7.0/24

section "Topology"
nsadd $T-x; nsadd $T-r
vlink ${T}a $T-x eth0; vlink ${T}b $T-r eth0
innns $T-x ip addr add 10.0.0.2/24 dev eth0
innns $T-r ip addr add 10.0.1.2/24 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main {
        route $S { next-hop 10.0.0.2; }
        route $F { next-hop 10.0.0.2 distance 30; }
        route $D { discard; }
    }
    bgp {
        local-as 65001;
        router-id 10.0.1.1;
        redistribute connected;
        redistribute static;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.1.2 { peer-as 65010; export accept-all; }
    }
}
EOF
cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.1.2;
protocol device { }
protocol bgp teraplane {
    local as 65010;
    neighbor 10.0.1.1 as 65001;
    ipv4 { import all; export none; };
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-r bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
BIRDC() { innns $T-r birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }

# bird_set: BIRD's table as one line, the prefixes sorted; fails when birdc
# does not answer, so a set is never read off a failed query.
bird_set() { local o; o=$(BIRDC show route) || return 1; grep -q "BIRD" <<<"$o" || return 1; awk '$1 ~ /^[0-9.]+\/[0-9]+$/ { print $1 }' <<<"$o" | sort | tr '\n' ' ' | sed 's/ $//'; }
# bird_is <prefix...>: BIRD has exactly these prefixes, read in one snapshot.
bird_is() { local got want; got=$(bird_set) || return 1; want=$(printf '%s\n' "$@" | sort | tr '\n' ' ' | sed 's/ $//'); [ "$got" = "$want" ]; }
# bird_since: when BIRD's session to us last became Established ("since"
# of `show protocols`); empty unless it is Established now.
bird_since() { BIRDC show protocols teraplane | awk '$1 == "teraplane" && $6 == "Established" { print $5 }'; }
established() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "10\.0\.1\.2 .*ESTABLISHED" >/dev/null; }
dump() { BIRDC show protocols teraplane | sed 's/^/    bird: /'; BIRDC show route | sed 's/^/    bird: /'; rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g; s/^/    fib: /'; }
ALL="$CA $CB $S $F $D"
DOWN="$CB $D"

section "both links up: BIRD learns the connected networks and the statics"
expect_eventually "BGP to 10.0.1.2 Established" 60 established
expect_eventually "BIRD has exactly: $ALL" 30 bird_is $ALL
SINCE=$(bird_since)
[ -n "$SINCE" ] && pass "BIRD's session Established since $SINCE" || fail "BIRD's session is not Established"

section "A loses its carrier (x's eth0 down): no commit"
innns $T-x ip link set eth0 down
# A's subnet, the static and the floating route through A go; B's subnet and
# the discard aggregate stay.
expect_eventually "BIRD has exactly: $DOWN" $LINK_BOUND_S bird_is $DOWN
sleep 2 # and it stays so: nothing announces them again behind the check
bird_is $DOWN && pass "still exactly $DOWN 2 s later" || fail "BIRD has $(bird_set) 2 s later, want $DOWN"

section "A's carrier back: everything announced again after the up hold"
innns $T-x ip link set eth0 up
# Not before the hold: through the up hold (UP_HOLD_S, one second for a
# first flap) BIRD keeps exactly what it had, sampled until just before it
# ends.
# One snapshot per sample, compared as it was read: a sample that differs
# (or a query that did not answer) is a failure with what it showed.
want=$(printf '%s\n' $DOWN | sort | tr '\n' ' ' | sed 's/ $//')
held=0 broke=false seen=""
end=$(($(date +%s%N) + UP_HOLD_S * 1000000000 - 150000000))
while [ "$(date +%s%N)" -lt "$end" ]; do
	if ! seen=$(bird_set); then broke=true seen="(no answer)"; break; fi
	if [ "$seen" != "$want" ]; then broke=true; break; fi
	held=$((held + 1))
done
! $broke && [ "$held" -gt 0 ] && pass "through the up hold BIRD kept exactly $DOWN ($held samples)" || fail "during the up hold BIRD had '$seen' ($held samples before), want $DOWN"
expect_eventually "BIRD has exactly: $ALL" $BACK_BOUND_S bird_is $ALL
# The session to B carried all of it: it never went down (the time it became
# Established is the same as before A's flap).
now=$(bird_since)
[ -n "$now" ] && [ "$now" = "$SINCE" ] && pass "BIRD's session stayed Established through A's flap (since $SINCE)" || fail "BIRD's session bounced: Established since '$now', was '$SINCE'"
established && pass "our session to BIRD Established" || fail "our session to BIRD is not Established"

[ "$FAIL" -gt 0 ] && dump
section "sanity"
if c=$(rc "$SOCK" show counters 2>&1) && [ -n "$c" ]; then
	pass "show counters answers"
	if echo "$c" | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
else
	fail "show counters failed"; fail "panics not read: show counters failed"
fi
finish
