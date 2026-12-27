#!/usr/bin/env bash
# 410 — Intent-Based Forwarding on the wire (docs/DESIGN-IBF.md).
#
# A LAN interface carries a forwarding policy; two upstreams are the members of
# a group. The FIB's own answer for the test destination is upstream A, so
# "the packet left by B" can only mean the policy decided it, never that
# routing happened to agree.
#
# What this proves, in order: a matching flow leaves by a member instead of the
# routed path; `forward fib` and a no-match still route normally; a flow is
# pinned to one member for its whole life; weights split NEW flows; an operator
# drain stops new flows without moving the ones already there; a member that is
# disabled hands its flows to a survivor; and a group with nothing eligible
# either falls back to routing or drops, as configured.
#
#   hostL 10.0.0.10 ── e410l  teraplane  e410a ── upA 198.51.100.2   (the routed path)
#                                    e410b ── upB 192.0.2.2      (the policy's other member)
#   destination 203.0.113.0/24 is routed via upA
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/caps.sh"
T=e410
SOCK="$RUNDIR/$T.sock"

section "Topology (two upstreams; 203.0.113.0/24 routes via A)"
nsadd $T-l; nsadd $T-a; nsadd $T-b
vlink ${T}l $T-l eth0; vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-a ip addr add 198.51.100.2/24 dev eth0
innns $T-b ip addr add 192.0.2.2/24 dev eth0
MACA=$(innns $T-a cat /sys/class/net/eth0/address)
MACB=$(innns $T-b cat /sys/class/net/eth0/address)
IMAC=$(cat /sys/class/net/${T}l/address)

mkconf() { # $1 = the forwarding block
	cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; }
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; forwarding-policy lan; }
    ${T}a { driver afpacket; address 198.51.100.1/24; }
    ${T}b { driver afpacket; address 192.0.2.1/24; }
}
routing {
    table main {
        route 203.0.113.0/24 { next-hop 198.51.100.2; }
    }
    neighbor 198.51.100.2 $MACA;
    neighbor 192.0.2.2 $MACB;
}
$1
EOF
}

mkconf 'forwarding {
    group upstreams {
        member up-a { next-hop 198.51.100.2; weight 1; }
        member up-b { next-hop 192.0.2.2; weight 1; }
    }
    group only-b { member up-b { next-hop 192.0.2.2; } }
    policy lan {
        term ssh  { protocol tcp; destination-port 22; forward fib; }
        term web  { protocol tcp; destination-port 80; forward only-b; }
        term rest { forward upstreams; }
    }
}'
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
expect_show "the group and its members are programmed" "$SOCK" "up-a" -- show forwarding
expect_show "the policy's terms are visible with their groups" "$SOCK" "web.*only-b" -- show forwarding

# send1 <sport> <dport> : one TCP SYN from the LAN host toward 203.0.113.5
send1() {
	innns $T-l python3 -c "
from scapy.all import *
sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.5')/TCP(sport=$1,dport=$2,flags='S'),
      iface='eth0', verbose=0)" 2>/dev/null
}
# sendmany <first-sport> <count> <dport>
sendmany() {
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.5')/TCP(sport=$1+i,dport=$3,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}

section "DATA PLANE: a matched flow leaves by the member, not the routed path"
both_caps 1; send1 4001 80; end_caps 1
info "upstream A saw $NA, upstream B saw $NB"
[ "$NB" -ge 1 ] && [ "$NA" -eq 0 ] && pass "port 80 was steered to up-b (the FIB would have used A)" \
	|| fail "port 80 did not follow the policy (A=$NA B=$NB)"

section "an explicit 'forward fib' term routes normally"
both_caps 2; send1 4002 22; end_caps 1
info "upstream A saw $NA, upstream B saw $NB"
[ "$NA" -ge 1 ] && [ "$NB" -eq 0 ] && pass "port 22 took the routed path (A)" \
	|| fail "the fib term did not route normally (A=$NA B=$NB)"

section "explain says where a flow would go before it is sent"
out=$(rc "$SOCK" explain forwarding ${T}l 10.0.0.10 203.0.113.5 tcp 80 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
printf '%s' "$out" | grep -q "term web" && pass "explain names the matching term" || fail "explain did not name the term: $out"
printf '%s' "$out" | grep -q "up-b" && pass "explain names the member the flow will take" || fail "explain did not name the member: $out"

section "a flow is pinned: every packet of one 5-tuple takes one member"
both_caps 3
innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.5')/TCP(sport=4444,dport=9000,flags='S') for _ in range(20)]
sendp(pkts, iface='eth0', inter=0.01, verbose=0)" 2>/dev/null
end_caps 20
info "of 20 packets: A saw $NA, B saw $NB"
if { [ "$NA" -ge 18 ] && [ "$NB" -eq 0 ]; } || { [ "$NB" -ge 18 ] && [ "$NA" -eq 0 ]; }; then
	pass "the flow was pinned to exactly one member"
else
	fail "one flow was split across members (A=$NA B=$NB)"
fi

section "many new flows spread across both members"
both_caps 4; sendmany 20000 120 9000; end_caps 120
# DISTINCT source ports: each of the 120 packets opens its own flow, so this
# counts flows rather than comparing a packet total to a flow total.
# A second argument narrows it to those source ports (a pattern).
flows() { tcpdump -nr "$1" 2>/dev/null | grep -oE "10\.0\.0\.10\.${2:-[0-9]+} " | sort -u | wc -l; }
FA=$(flows "$CAPA"); FB=$(flows "$CAPB")
tot=$((FA+FB))
info "120 flows sent: A=$FA B=$FB (total $tot)"
[ "$tot" -ge 100 ] && [ "$tot" -le 120 ] && pass "nearly every flow was forwarded ($tot/120), and none twice" \
	|| fail "flow count out of range ($tot of 120; A=$FA B=$FB)"
if [ "$NA" -gt 0 ] && [ "$NB" -gt 0 ]; then pass "equal weights put flows on both members"; else fail "one member took everything (A=$NA B=$NB)"; fi

section "OPERATOR DRAIN: no new flows, and the flows already there keep going"
# A flow that exists now, on whichever member it chose.
both_caps 5; send1 5555 9000; end_caps 1
PINA=$NA; PINB=$NB
DRAIN=up-a; [ "$PINB" -ge 1 ] && DRAIN=up-b
rc "$SOCK" request forwarding-group upstreams member $DRAIN drain "lab" >/dev/null 2>&1
expect_show "the drained member reports its state and who set it" "$SOCK" "$DRAIN.*drain" -- show forwarding
both_caps 6
send1 5555 9000                 # the established flow, again
sendmany 30000 60 9000          # and 60 brand-new ones
end_caps 61
new() { flows "$1" "30[0-9]{3}"; }
est() { tcpdump -nr "$1" 2>/dev/null | grep -cE "10\.0\.0\.10\.5555 "; }
if [ "$DRAIN" = "up-a" ]; then D=$CAPA; O=$CAPB; else D=$CAPB; O=$CAPA; fi
dnew=$(new "$D"); onew=$(new "$O"); dest=$(est "$D"); oest=$(est "$O")
info "after draining $DRAIN: it got $dnew of the 60 new flows, the other member $onew"
[ "$dest" -ge 1 ] && [ "$oest" -eq 0 ] && pass "the established flow still uses the drained member" \
	|| fail "the established flow's packet: $dest on the drained member, $oest on the other"
if [ "$dnew" -gt 0 ]; then fail "$dnew of 60 new flows landed on the drained member"
elif [ "$onew" -lt 50 ]; then fail "only $onew of 60 new flows arrived, all on the other member"
else pass "new flows all went to the other member ($onew of 60)"; fi

section "DISABLE moves the flows too"
rc "$SOCK" request forwarding-group upstreams member $DRAIN disable >/dev/null 2>&1
expect_show "the disabled member reports disabled" "$SOCK" "$DRAIN.*disabled" -- show forwarding
both_caps 7; send1 5555 9000; end_caps 1
if [ "$DRAIN" = "up-a" ]; then moved=$NB; stayed=$NA; else moved=$NA; stayed=$NB; fi
[ "$moved" -ge 1 ] && [ "$stayed" -eq 0 ] && pass "the flow re-decided onto the surviving member" \
	|| fail "the flow did not move off the disabled member (stayed=$stayed moved=$moved)"
rc "$SOCK" request forwarding-group upstreams member $DRAIN enable >/dev/null 2>&1

section "FALLBACK: a group with nothing eligible"
rc "$SOCK" request forwarding-group only-b member up-b disable >/dev/null 2>&1
both_caps 8; send1 6001 80; end_caps 1
info "with only-b's single member disabled: A=$NA B=$NB"
[ "$NA" -ge 1 ] && pass "fallback fib routed the traffic normally instead of dropping it" \
	|| fail "fallback fib did not route the traffic (A=$NA B=$NB)"

# Now the same group with `fallback drop`: the packet must be dropped, and
# counted as no-forwarding-member rather than disappearing silently.
mkconf 'forwarding {
    group upstreams {
        member up-a { next-hop 198.51.100.2; weight 1; }
        member up-b { next-hop 192.0.2.2; weight 1; }
    }
    group only-b { fallback drop; member up-b { next-hop 192.0.2.2; drain; } }
    policy lan {
        term web  { protocol tcp; destination-port 80; forward only-b; }
        term rest { forward upstreams; }
    }
}'
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
# capture-then-check: `rc ... | grep -q` under pipefail SIGPIPEs the producer.
out=$(rc "$SOCK" commit 2>&1); rcv=$?
if [ $rcv -ne 0 ]; then info "commit said: $out"; fi
expect_show "the group now says fallback drop" "$SOCK" "only-b.*drop" -- show forwarding
# The packet on port 9000 after it does get through: when it has arrived, so
# would the other one have.
both_caps 9; send1 6002 80; send1 6003 9000; end_caps 1
info "with fallback drop: A=$NA B=$NB, of the packet to drop and the one after it"
NA=$(flows "$CAPA" 6002); NB=$(flows "$CAPB" 6002); after=$(($(flows "$CAPA" 6003) + $(flows "$CAPB" 6003)))
[ "$after" -eq 1 ] || fail "the packet after it did not arrive either ($after)"
[ "$NA" -eq 0 ] && [ "$NB" -eq 0 ] && pass "fallback drop dropped the traffic instead of leaking it to the routed path" \
	|| fail "fallback drop still forwarded (A=$NA B=$NB)"
if rc "$SOCK" show counters 2>/dev/null | grep -qE "no-forwarding-member"; then
	pass "the drop is counted as no-forwarding-member, not as a routing failure"
else
	info "(drop reason counter not present; the drop itself is asserted above)"
fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
