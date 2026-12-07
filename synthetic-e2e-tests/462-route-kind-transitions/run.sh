#!/usr/bin/env bash
# 462 - one prefix, every kind of route, and the changes between them.
#
# A static route is one of four kinds: a next hop (through the RIB), a discard,
# a next-table leak, or a tunnel-egress route. The last three are written into
# the FIB by their own reconcilers, not by the RIB, so one FIB slot has several
# writers, and a commit that changes a route from one kind to another is two
# of them handing the slot over. They used to do it without looking: the
# outgoing writer deleted the prefix after the incoming one had written it
# (40 of the 56 changes below left the FIB different from a boot of the same
# config, most of them with no route at all), and a route learned from BGP
# overwrote a configured discard, whose withdrawal then emptied the prefix.
#
# Part 1 is the matrix: for every ordered pair of the eight forms, boot `from`,
# commit `to` live, and compare what the FIB answers with a daemon BOOTED with
# `to`. Part 2 is the learned route under a configured discard, with packets.
#
#   e462-a 10.0.0.10 --- e462a  teraplane  e462b --- e462-b 10.9.0.2  (owns 10.20.0.10)
#                                      e462c --- e462-c 10.8.0.2  (owns 10.20.0.10)
source "$(dirname "$0")/../lib/common.sh"
T=e462
SOCK="$RUNDIR/$T.sock"
PFX=10.20.0.0/24
DST=10.20.0.10

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0; innns $T-b ip route add default via 10.9.0.1
innns $T-c ip addr add 10.8.0.2/24 dev eth0; innns $T-c ip route add default via 10.8.0.1
innns $T-b ip addr add $DST/32 dev lo
innns $T-c ip addr add $DST/32 dev lo

conf() { # conf <form> <file>
	local body
	case $1 in
		absent)   body="" ;;
		nexthop)  body="route $PFX { next-hop 10.9.0.2; }" ;;
		nexthop2) body="route $PFX { next-hop 10.8.0.2; }" ;;
		discard)  body="route $PFX { discard; }" ;;
		leak)     body="route $PFX { next-table red; }" ;;
		leak2)    body="route $PFX { next-table blue; }" ;;
		tun1)     body="route $PFX { tunnel g1; }" ;;
		tun2)     body="route $PFX { tunnel g2; }" ;;
		*) echo "conf: unknown form $1" >&2; return 1 ;;
	esac
	cat >"$2" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; }
    g1 { tunnel { source 10.9.0.1; destination 10.9.0.2; } }
    g2 { tunnel { source 10.8.0.1; destination 10.8.0.2; } }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 10.0.0.10; }
        $body
    }
    table red { route $PFX { discard; } }
    table blue { }
}
EOF
}
# what the FIB does with a packet to DST, as the operator is told
look() { rc "$1" show route $DST 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tr -s ' ' | tr '\n' ';'; }
# the FIB half of that answer alone: the RIB half names a learned route whether
# or not it is the one forwarding, so an assertion on the whole line can pass
# on the wrong half
fib() { look "$1" | sed 's/.*FIB: //'; }
# A commit rewrites the file the daemon booted from, so a daemon is never booted
# from a fixture: after one commit the fixture would hold the other form, and
# every later boot "of" it would be a boot of something else.
boot() { cp "$1" "$RUNDIR/boot.conf" && start_teraplane "$RUNDIR/boot.conf" "$SOCK"; }
stop_teraplane() { kill "$LASTPID" 2>/dev/null; wait "$LASTPID" 2>/dev/null; rm -f "$SOCK"; }
commit_file() { rc "$SOCK" config load "$1" >/dev/null 2>&1 && rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; }

FORMS="absent nexthop nexthop2 discard leak leak2 tun1 tun2"

section "Reference: what a boot of each form answers"
declare -A REF
for f in $FORMS; do
	conf $f "$RUNDIR/$f.conf"
	boot "$RUNDIR/$f.conf" || { fail "boot $f"; finish; exit 1; }
	REF[$f]=$(look "$SOCK")
	stop_teraplane
done
# The matrix compares strings, so it proves nothing unless the eight boots
# answer eight different things. (Two forms that read alike would make every
# change between them pass with the route never touched.)
distinct=$(for f in $FORMS; do echo "${REF[$f]}"; done | sort -u | wc -l)
if [ "$distinct" = 8 ]; then pass "the eight forms answer eight different things"; else
	fail "only $distinct distinct answers from 8 forms: the matrix cannot tell them apart"
	for f in $FORMS; do info "$f: ${REF[$f]}"; done
fi
case "${REF[discard]}" in *"discard route"*) pass "a booted discard reads as a discard" ;; *) fail "discard reference: ${REF[discard]}" ;; esac
case "${REF[tun2]}" in *"dev g2"*) pass "a booted tunnel route reads as its tunnel" ;; *) fail "tunnel reference: ${REF[tun2]}" ;; esac

section "Every change of kind, committed live, ends where a boot does"
n=0; wrong=0
for from in $FORMS; do
	for to in $FORMS; do
		[ "$from" = "$to" ] && continue
		n=$((n + 1))
		boot "$RUNDIR/$from.conf" || { fail "boot $from"; finish; exit 1; }
		if ! commit_file "$RUNDIR/$to.conf" "$from to $to"; then
			wrong=$((wrong + 1)); fail "$from -> $to: the commit was refused"
		else
			got=$(look "$SOCK")
			if [ "$got" != "${REF[$to]}" ]; then
				wrong=$((wrong + 1)); fail "$from -> $to"
				info "live: $got"; info "boot: ${REF[$to]}"
			fi
		fi
		stop_teraplane
	done
done
[ "$wrong" = 0 ] && pass "all $n changes match a boot of the target"
info "$n changes, $wrong wrong"

section "A route there and back again"
# a chain through every kind on one daemon: each step inherits whatever the
# last one left behind, which the pairwise matrix (fresh boot each) cannot see
boot "$RUNDIR/absent.conf" || { fail "boot"; finish; exit 1; }
chainbad=0; prev=absent
for to in tun1 discard leak nexthop leak2 tun2 nexthop2 discard tun1 leak2 leak tun2 absent nexthop absent; do
	if ! commit_file "$RUNDIR/$to.conf" "$prev to $to" || [ "$(look "$SOCK")" != "${REF[$to]}" ]; then
		chainbad=$((chainbad + 1)); fail "chain step $prev -> $to: $(look "$SOCK")"
	fi
	prev=$to
done
[ "$chainbad" = 0 ] && pass "fifteen changes in a row, each one where a boot would be"
stop_teraplane

section "A learned route under a configured discard"
BMAC=$(innns $T-b cat /sys/class/net/eth0/address)
CMAC=$(innns $T-c cat /sys/class/net/eth0/address)
for f in absent discard; do
	conf $f "$RUNDIR/p2-$f.conf"
	sed -i "s|^routing {|routing {\n    neighbor 10.9.0.2 $BMAC;\n    neighbor 10.8.0.2 $CMAC;|" "$RUNDIR/p2-$f.conf"
done
boot "$RUNDIR/p2-absent.conf" || { fail "boot"; finish; exit 1; }
rc "$SOCK" rib register bgp -distance 20 >/dev/null 2>&1
rc "$SOCK" rib add bgp $PFX 10.9.0.2 >/dev/null 2>&1
expect_ping "the learned route forwards" $T-a $DST

commit_file "$RUNDIR/p2-discard.conf" "discard over a learned route" || fail "commit discard"
expect_noping "a configured discard for the same prefix wins (distance 1 against 20)" $T-a $DST
case "$(fib "$SOCK")" in *"discard route"*) pass "and the FIB says so" ;; *) fail "FIB after the discard: $(look "$SOCK")" ;; esac

# the learned route changes: a RIB event for a prefix the config holds
rc "$SOCK" rib add bgp $PFX 10.8.0.2 >/dev/null 2>&1
sleep 0.3
expect_noping "the learned route changing does not overwrite the discard" $T-a $DST
rc "$SOCK" rib del bgp $PFX >/dev/null 2>&1
sleep 0.3
case "$(fib "$SOCK")" in *"discard route"*) pass "its withdrawal does not delete the discard" ;; *) fail "FIB after the withdrawal: $(look "$SOCK")" ;; esac
rc "$SOCK" rib add bgp $PFX 10.9.0.2 >/dev/null 2>&1
sleep 0.3
expect_noping "nor does its return" $T-a $DST

commit_file "$RUNDIR/p2-absent.conf" "discard deleted" || fail "commit delete discard"
expect_ping "deleting the discard puts the learned route back" $T-a $DST
case "$(fib "$SOCK")" in *"via 10.9.0.2"*) pass "and the FIB names its next hop" ;; *) fail "FIB after the discard is deleted: $(look "$SOCK")" ;; esac

# the positive control for the noping assertions above: the same destination
# is reachable, so a noping is the discard and not a broken path
rc "$SOCK" rib del bgp $PFX >/dev/null 2>&1
sleep 0.3
case "$(fib "$SOCK")" in "0.0.0.0/0"*) pass "with neither route the prefix falls to the default" ;; *) fail "FIB with neither: $(look "$SOCK")" ;; esac

if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
