#!/usr/bin/env bash
# 516 - two Teraplanes, three links, and two return strands crossed.
#
# Router A needs all three links (min-links 3), router B needs one. Link 0
# is cabled straight. Links 1 and 2 run through a box in the middle where
# the strands from A go to the right ports on B, but the strands back are
# swapped: what b1 sends arrives on a2, and what b2 sends arrives on a1.
#
#   [A] bond0 10.0.16.1 +-- e516a0 ======================== e516b0 --+ bond0 10.0.16.2 [B]
#        min-links 3    +-- e516a1 == x1 \  (middle)  / y1 == e516b1 --+   min-links 1
#                       +-- e516a2 == x2 /  y1 -> x2  \ y2 == e516b2 --+
#                                            y2 -> x1
#
# Every port hears fresh LACPDUs, but on links 1 and 2 the partner names
# another port of the receiving end, so those links never come into sync.
# A has one usable link of three and sends nothing. If it went on offering
# link 0, B (needing one) would send into a bundle with no way back.
#
# What the lab holds the pair to: A is below min-links and says so, and,
# once A has given the crossed links the time any negotiation takes
# (RefuseWait, 6 s), B does not distribute on link 0 either, steadily. Once the strands are put
# right, the bundle forms on all three links and traffic passes.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e516
SA="$RUNDIR/$T-a.sock"; SB="$RUNDIR/$T-b.sock"

quiet() { # <interface> : the host's kernel sends nothing of its own on it
	sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1"
	ip link set "$1" arp off
	ip link set "$1" up
	ethtool -K "$1" tx off rx off >/dev/null 2>&1
}
pair() { # <end> <other end>
	ip link del "$1" 2>/dev/null
	ip link add "$1" type veth peer name "$2"
	quiet "$1"; quiet "$2"
	_LINK+=("$1")
}
FA() { lacp_field "$SA" bond0 "${T}$1" "$2"; }
FB() { lacp_field "$SB" bond0 "${T}$1" "$2"; }

section "Topology (link 0 straight; links 1 and 2 with their return strands crossed)"
pair ${T}a0 ${T}b0
pair ${T}a1 ${T}x1
pair ${T}a2 ${T}x2
pair ${T}b1 ${T}y1
pair ${T}b2 ${T}y2
for i in x1 x2 y1 y2; do tc qdisc add dev ${T}$i clsact; done
strand() { # <from> <to> : what arrives on <from> leaves on <to>
	tc filter del dev ${T}$1 ingress prio 10 2>/dev/null
	tc filter add dev ${T}$1 ingress prio 10 matchall action mirred egress redirect dev ${T}$2
}
strand x1 y1; strand x2 y2   # A to B: straight
strand y1 x2; strand y2 x1   # B to A: crossed
conf() { # <a|b> <bond address> <min-links>
	cat <<CONF
system {
    hostname $T-$1;
}
interfaces {
    ${T}${1}0 { driver afpacket; }
    ${T}${1}1 { driver afpacket; }
    ${T}${1}2 { driver afpacket; }
    bond0  { bond { member ${T}${1}0; member ${T}${1}1; member ${T}${1}2; lacp active; min-links $3; } address $2/24; }
}
routing {
    table main {
    }
}
CONF
}
conf a 10.0.16.1 3 >"$RUNDIR/a.conf"
conf b 10.0.16.2 1 >"$RUNDIR/b.conf"
capture root ${T}y1 "ether proto 0x8809" "$RUNDIR/fromB1.pcap"; CAP=$_CAP_PID
start_teraplane "$RUNDIR/a.conf" "$SA" || { fail "router A start"; finish; exit 1; }
start_teraplane "$RUNDIR/b.conf" "$SB" || { fail "router B start"; finish; exit 1; }

section "crossed: A is below min-links, and B does not send into it"
heard_everywhere() { for m in 0 1 2; do [ "$(FA a$m rxPdus)" -ge 2 ] 2>/dev/null && [ "$(FB b$m rxPdus)" -ge 2 ] 2>/dev/null || return 1; done; }
expect_eventually "every port hears LACPDUs" 15 heard_everywhere
A_below() { rc "$SA" show bonds 2>/dev/null | grep -q "bond0 is down (below min-links)"; }
expect_eventually "A: bond0 is down (below min-links)" 20 A_below
# A's own verdict, from its LACP: link 0 held out for being below.
A_held() { rc "$SA" show bonds 2>/dev/null | grep -qE "${T}a0 +waiting \(below min-links\)"; }
expect_eventually "A holds ${T}a0 out of sync: it has counted the crossed links out" 15 A_held
# From here on, sampled for twenty seconds: B never distributes on link 0
# and A never comes back up.
bad=0; samples=0
for i in $(seq 1 20); do
	out=$(rc "$SA" show bonds 2>/dev/null); sb=$(FB b0 state)
	if [ -n "$out" ] && [ -n "$sb" ]; then
		samples=$((samples + 1))
		if [ "$sb" = distributing ] || ! grep -q "bond0 is down (below min-links)" <<<"$out"; then
			bad=$((bad + 1)); info "at ${i}s: B's ${T}b0 is $sb; A: $(grep 'bond0 is' <<<"$out")"
		fi
	fi
	sleep 1
done
[ "$bad" = 0 ] && [ "$samples" -ge 15 ] && pass "twenty seconds: B never distributed on ${T}b0 and A stayed below min-links ($samples samples)" || fail "$bad of $samples samples had B distributing on ${T}b0 or A up"
for m in 1 2; do
	[ "$(FA a$m state)" != distributing ] && pass "A's ${T}a$m is not in the bundle ($(FA a$m state))" || fail "A's ${T}a$m distributes"
done
rc "$SA" show bonds 2>/dev/null | sed 's/^/    A: /'
rc "$SB" show bonds 2>/dev/null | sed 's/^/    B: /'
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
N=$(tcpdump -nr "$RUNDIR/fromB1.pcap" 2>/dev/null | wc -l)
[ "$N" -ge 10 ] && pass "pcap on the crossed strand: $N LACPDUs from ${T}b1 on their way to ${T}a2" || fail "pcap on the crossed strand: $N LACPDUs"
tcpdump -vnr "$RUNDIR/fromB1.pcap" -c1 2>/dev/null | grep -A3 'Partner Information' | sed 's/^/    /'

section "the strands put right: the bundle forms on all three links"
strand y1 x1; strand y2 x2
all() { for m in 0 1 2; do [ "$(FA a$m state)" = distributing ] && [ "$(FB b$m state)" = distributing ] || return 1; done; }
expect_eventually "all three links are distributing at both ends" 30 all
info "bundle formed ${WAIT_ELAPSED_MS} ms after the strands were put right"
rping() { rc "$SA" ping 10.0.16.2 -count 3 2>/dev/null | grep -qE "[1-9][0-9]* (packets )?received"; }
expect_eventually "A pings B's bond address over the bundle" 10 rping
rc "$SA" show bonds 2>/dev/null | sed 's/^/    A: /'

if rc "$SA" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
