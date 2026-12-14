#!/usr/bin/env bash
# 512 - a member link moves from one bond to another in a single commit.
#
# Two pairs of bonds, one static and one LACP. In each pair the first bond
# has one member and the second has two; one commit takes a member out of the
# second and puts it in the first, and a later commit moves it back. The far
# end (kernel bonds) is recabled to match.
#
#   Teraplane  sa 10.1.1.1 -- s0            ksa 10.1.1.10   static (balance-xor)
#              sz 10.1.2.1 -- s1* s2        ksz 10.1.2.10
#              la 10.1.3.1 -- l0            kla 10.1.3.10   LACP (802.3ad)
#              lz 10.1.4.1 -- l1* l2        klz 10.1.4.10
#                                           (* the member that moves)
#
# The router goes through its bonds by name, so the bond that gains the
# member is written before the bond that loses it. What the lab holds it to:
# the member is its new bond's afterwards, in both directions of the move:
#   - LACP negotiates on it for the new bond (the LACPDU gate is not left off);
#   - with the new bond's other member down it carries the bond's traffic;
#   - the bond that lost it goes on working over what it has left.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/lacp.sh"
T=e512
SOCK="$RUNDIR/$T.sock"
NS=$T-p
kbond_need

section "Topology (six member links to kernel bonds in one namespace)"
nsadd $NS
for m in s0 s1 s2 l0 l1 l2; do mlink ${T}$m $NS $m; done
kbond_static $NS ksa 10.1.1.10/24 s0
kbond_static $NS ksz 10.1.2.10/24 s1 s2
kbond $NS kla 10.1.3.10/24 "lacp_rate fast" l0
kbond $NS klz 10.1.4.10/24 "lacp_rate fast" l1 l2
mkconf() { cat <<CONF
system {
    hostname $T;
}
interfaces {
$(for m in s0 s1 s2 l0 l1 l2; do echo "    ${T}$m { driver afpacket; }"; done)
    sa { bond { $1 } address 10.1.1.1/24; }
    sz { bond { $2 } address 10.1.2.1/24; }
    la { bond { $3 lacp active; } address 10.1.3.1/24; }
    lz { bond { $4 lacp active; } address 10.1.4.1/24; }
}
routing {
    table main {
    }
}
CONF
}
# Three files: the daemon rewrites the one it booted from on every commit.
START=("member ${T}s0;" "member ${T}s1; member ${T}s2;" "member ${T}l0;" "member ${T}l1; member ${T}l2;")
MOVED=("member ${T}s0; member ${T}s1;" "member ${T}s2;" "member ${T}l0; member ${T}l1;" "member ${T}l2;")
mkconf "${START[@]}" >"$RUNDIR/teraplane.conf"
mkconf "${MOVED[@]}" >"$RUNDIR/moved.conf"
mkconf "${START[@]}" >"$RUNDIR/back.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# kping <kernel bond> <address> : one ping that has to resolve the router's
# address first. Without that the check is weak: the router answers a ping
# for any of its addresses whatever interface it arrived on, so a member
# whose frames are taken for another interface's would still pass. ARP is
# answered only on the interface that owns the address.
kping() {
	ip -n $NS neigh flush dev "$1" 2>/dev/null
	ip netns exec $NS ping -c1 -W1 -I "$1" "$2" >/dev/null 2>&1
}
# recable <member> <from> <to> : the far end moves the link to another bond.
recable() {
	ip -n $NS link set "$1" nomaster
	ip -n $NS link set "$1" down
	ip -n $NS link set "$1" master "$3" || fail "the far end: $1 into $3"
	ip -n $NS link set "$1" up
}
# far <member> up|down : the far end of a link; the router's end follows.
far() { ip -n $NS link set "$1" "$2"; }
all_reach() {
	expect_eventually "$1: static sa answers" 10 kping ksa 10.1.1.1
	expect_eventually "$1: static sz answers" 10 kping ksz 10.1.2.1
	expect_eventually "$1: LACP la answers" 20 kping kla 10.1.3.1
	expect_eventually "$1: LACP lz answers" 20 kping klz 10.1.4.1
}

section "before: every bond carries traffic"
for m in l1 l2; do expect_eventually "lz has ${T}$m distributing" 20 lacp_is "$SOCK" lz ${T}$m state distributing; done
expect_eventually "la has ${T}l0 distributing" 20 lacp_is "$SOCK" la ${T}l0 state distributing
all_reach "before"

section "one commit moves s1 from sz to sa and l1 from lz to la"
rc "$SOCK" config load "$RUNDIR/moved.conf" >/dev/null 2>&1
expect_ok "commit the move" rc "$SOCK" commit
recable s1 ksz ksa
recable l1 klz kla
rc "$SOCK" show bonds 2>/dev/null | sed 's/^/    /'
expect_eventually "la negotiates on the member it gained: ${T}l1 distributing" 20 lacp_is "$SOCK" la ${T}l1 state distributing
expect_eventually "the kernel's kla has l1 in the bundle with Teraplane" 20 kbond_bundled $NS kla l1
[ "$(lacp_field "$SOCK" lz ${T}l1 state)" = "" ] && pass "lz no longer lists ${T}l1" || fail "lz still lists ${T}l1"
all_reach "after the move"

section "the moved member alone carries its new bond"
far s0 down; far l0 down
expect_eventually "la: ${T}l0 is out (link down)" 10 lacp_is "$SOCK" la ${T}l0 up false
expect_eventually "static sa answers over s1 alone" 10 kping ksa 10.1.1.1
expect_eventually "LACP la answers over l1 alone" 10 kping kla 10.1.3.1
expect_eventually "sz answers over s2, the member it kept" 10 kping ksz 10.1.2.1
expect_eventually "lz answers over l2, the member it kept" 10 kping klz 10.1.4.1
far s0 up; far l0 up
expect_eventually "la has ${T}l0 distributing again" 20 lacp_is "$SOCK" la ${T}l0 state distributing

section "a second commit moves both back (the later bond gains this time)"
rc "$SOCK" config load "$RUNDIR/back.conf" >/dev/null 2>&1
expect_ok "commit the move back" rc "$SOCK" commit
recable s1 ksa ksz
recable l1 kla klz
expect_eventually "lz negotiates on ${T}l1 again: distributing" 20 lacp_is "$SOCK" lz ${T}l1 state distributing
expect_eventually "the kernel's klz has l1 in the bundle with Teraplane" 20 kbond_bundled $NS klz l1
all_reach "after the move back"
far s2 down; far l2 down
expect_eventually "lz: ${T}l2 is out (link down)" 10 lacp_is "$SOCK" lz ${T}l2 up false
expect_eventually "static sz answers over s1 alone" 10 kping ksz 10.1.2.1
expect_eventually "LACP lz answers over l1 alone" 10 kping klz 10.1.4.1
expect_eventually "sa answers over s0" 10 kping ksa 10.1.1.1
expect_eventually "la answers over l0" 10 kping kla 10.1.3.1
far s2 up; far l2 up

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
