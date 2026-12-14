#!/usr/bin/env bash
# 517 - strands crossed between two LACP bundles.
#
# Two routers, two bundles between them: A-B and C-D, two links each. Router
# X has bonds A (min-links 2) and C, router Y has B (min-links 1) and D. The
# first link of each is cabled straight; the second runs through a patch
# panel in the middle.
#
#   X: bondA e517xa0 ================================ e517yb0 bondB :Y
#            e517xa1 == ma1 \                / mb1 == e517yb1
#   X: bondC e517xc0 ================================ e517yd0 bondD :Y
#            e517xc1 == mc1 /   (the panel)  \ md1 == e517yd1
#
# At the panel the strands from A's and C's second ports are swapped: A's
# reaches D, C's reaches B. B's and D's still reach A and C. Every port
# hears fresh LACPDUs, and on A's second link B names C as its partner.
#
# What the lab holds the pair to: A counts that link out and, below its
# min-links, stops offering the first; B (needing one link) then does not
# distribute into A, steadily. Once the panel is put right, both bundles
# form on both links and traffic passes.
SCENARIO_TIMEOUT=${SCENARIO_TIMEOUT:-240}
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e517
SX="$RUNDIR/$T-x.sock"; SY="$RUNDIR/$T-y.sock"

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
strand() { # <from> <to> : what arrives on <from> leaves on <to>
	tc filter del dev ${T}$1 ingress prio 10 2>/dev/null
	tc filter add dev ${T}$1 ingress prio 10 matchall action mirred egress redirect dev ${T}$2
}
F() { lacp_field "$1" "$2" "${T}$3" "$4"; } # <socket> <bond> <member> <field>
bundled() { # <socket> <bond> <member>...
	local s="$1" b="$2" m; shift 2
	for m in "$@"; do [ "$(F "$s" "$b" "$m" state)" = distributing ] || return 1; done
}
all_bundled() {
	bundled "$SX" bondA xa0 xa1 && bundled "$SY" bondB yb0 yb1 &&
		bundled "$SX" bondC xc0 xc1 && bundled "$SY" bondD yd0 yd1
}

section "Topology (two bundles, the second link of each through a patch panel)"
pair ${T}xa0 ${T}yb0
pair ${T}xc0 ${T}yd0
pair ${T}xa1 ${T}ma1
pair ${T}xc1 ${T}mc1
pair ${T}yb1 ${T}mb1
pair ${T}yd1 ${T}md1
for i in ma1 mb1 mc1 md1; do tc qdisc add dev ${T}$i clsact; done
straight() { strand ma1 mb1; strand mb1 ma1; strand mc1 md1; strand md1 mc1; }
straight
cat >"$RUNDIR/x.conf" <<CONF
system {
    hostname $T-x;
}
interfaces {
    ${T}xa0 { driver afpacket; }
    ${T}xa1 { driver afpacket; }
    ${T}xc0 { driver afpacket; }
    ${T}xc1 { driver afpacket; }
    bondA { bond { member ${T}xa0; member ${T}xa1; lacp active; min-links 2; } address 10.0.17.1/24; }
    bondC { bond { member ${T}xc0; member ${T}xc1; lacp active; } address 10.0.18.1/24; }
}
routing {
    table main {
    }
}
CONF
cat >"$RUNDIR/y.conf" <<CONF
system {
    hostname $T-y;
}
interfaces {
    ${T}yb0 { driver afpacket; }
    ${T}yb1 { driver afpacket; }
    ${T}yd0 { driver afpacket; }
    ${T}yd1 { driver afpacket; }
    bondB { bond { member ${T}yb0; member ${T}yb1; lacp active; min-links 1; } address 10.0.17.2/24; }
    bondD { bond { member ${T}yd0; member ${T}yd1; lacp active; } address 10.0.18.2/24; }
}
routing {
    table main {
    }
}
CONF
start_teraplane "$RUNDIR/x.conf" "$SX" || { fail "router X start"; finish; exit 1; }
start_teraplane "$RUNDIR/y.conf" "$SY" || { fail "router Y start"; finish; exit 1; }
expect_eventually "both bundles form on both links" 20 all_bundled

section "the panel swaps the strands from A's and C's second ports"
# B's LACPDUs from its second port, where they enter the panel; the panel
# hands them to A's second port. (A redirected frame is not seen leaving.)
capture root ${T}mb1 "ether proto 0x8809" "$RUNDIR/toA.pcap"; CAP=$_CAP_PID
strand ma1 md1; strand mc1 mb1
A_held() { rc "$SX" show bonds 2>/dev/null | grep -qE "${T}xa0 +waiting \(below min-links\)"; }
expect_eventually "A holds ${T}xa0 out of sync: it has counted the crossed link out" 20 A_held
bad=0; samples=0
for i in $(seq 1 20); do
	out=$(rc "$SX" show bonds 2>/dev/null); sb=$(F "$SY" bondB yb0 state)
	if [ -n "$out" ] && [ -n "$sb" ]; then
		samples=$((samples + 1))
		if [ "$sb" = distributing ] || ! grep -qE "bondA is down \(below min-links\)" <<<"$out"; then
			bad=$((bad + 1)); info "at ${i}s: B's ${T}yb0 is $sb; A: $(grep 'bondA is' <<<"$out")"
		fi
	fi
	sleep 1
done
[ "$bad" = 0 ] && [ "$samples" -ge 15 ] && pass "twenty seconds: B never distributed on ${T}yb0 and A stayed below min-links ($samples samples)" || fail "$bad of $samples samples had B distributing on ${T}yb0 or A up"
rc "$SX" show bonds 2>/dev/null | sed 's/^/    X: /'
rc "$SY" show bonds 2>/dev/null | sed 's/^/    Y: /'
kill $CAP 2>/dev/null; wait $CAP 2>/dev/null
CSYS=$(lacp_field "$SX" bondC - lacp.system); BSYS=$(lacp_field "$SY" bondB - lacp.system)
info "C's system $CSYS, B's system $BSYS"
# What A's second port hears: B's LACPDUs, naming C as B's partner there.
n=$(tcpdump -vnr "$RUNDIR/toA.pcap" 2>/dev/null | grep -A1 'Partner Information' | grep -ci "System $CSYS")
if [ "$n" -ge 5 ]; then
	pass "pcap of what reaches A's second port: $n of B's LACPDUs name C ($CSYS) as their partner"
else
	fail "pcap of what reaches A's second port: $n LACPDUs naming C ($CSYS) as their partner"
	tcpdump -vnr "$RUNDIR/toA.pcap" -c2 2>/dev/null | sed 's/^/    /'
fi

section "the panel put right: both bundles form on both links"
straight
expect_eventually "both bundles form on both links again" 30 all_bundled
info "bundles formed ${WAIT_ELAPSED_MS} ms after the panel was put right"
ping_from() { rc "$1" ping "$2" -count 3 2>/dev/null | grep -qE "[1-9][0-9]* (packets )?received"; }
expect_eventually "A pings B over its bundle" 10 ping_from "$SX" 10.0.17.2
expect_eventually "C pings D over its bundle" 10 ping_from "$SX" 10.0.18.2

if rc "$SX" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
