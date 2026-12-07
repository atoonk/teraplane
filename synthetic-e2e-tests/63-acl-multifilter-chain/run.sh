#!/usr/bin/env bash
# 63 — attaching MULTIPLE filters to one direction: `ingress-acl [ a b ]`. Filter a is
# evaluated first; a filter with no default-action falls through to the next, a matching
# term is terminal (so a permit in a short-circuits a deny in b), and only traffic a did
# not decide reaches b. This is how operators layer a customer policy over a base policy.
#
#   hostA 10.0.0.10 ─ e63a (ingress-acl [ a b ]) teraplane e63b ─ hostB 10.0.1.10
#   a: permit :22, deny :23, (no default -> fall through)   b: deny :22, deny :25, default permit
source "$(dirname "$0")/../lib/common.sh"
T=e63
SOCK="$RUNDIR/$T.sock"
D=10.0.1.10
syn() { innns $T-a python3 -c "from scapy.all import *; send(IP(dst='$D')/TCP(sport=4000,dport=$1,flags='S'), count=3, verbose=0)" 2>/dev/null; }
reaches() { # <port> -> "yes"/"no"
	ip netns exec $T-b tcpdump -i eth0 -n --immediate-mode -w "$RUNDIR/r.pcap" "tcp port $1" >/dev/null 2>&1 & local q=$!
	sleep 0.4; syn "$1"; sleep 0.3; kill $q 2>/dev/null; wait $q 2>/dev/null
	if tcpdump -n -r "$RUNDIR/r.pcap" 2>/dev/null | grep -qE "> 10\.0\.1\.10\.$1"; then echo yes; else echo no; fi
}

section "Topology"
nsadd $T-a; nsadd $T-b
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.0.1.10/24 dev eth0; innns $T-b ip route add default via 10.0.1.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; ingress-acl [ a b ]; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
acl {
    filter a { term ok22 { protocol tcp; destination-port 22; action permit; }
               term no23 { protocol tcp; destination-port 23; action deny; } }
    filter b { term no22 { protocol tcp; destination-port 22; action deny; }
               term no25 { protocol tcp; destination-port 25; action deny; }
               default-action permit; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
_ping $T-b "" 10.0.0.10 >/dev/null 2>&1

section "the attachment is shown in order"
expect_show "show acl shows both filters attached to the ingress (a,b)" "$SOCK" "a,b" -- show acl

section "filter a wins: its permit :22 short-circuits filter b's deny :22"
a22=$(acl_hits "$SOCK" ok22); b22=$(acl_hits "$SOCK" no22)
r=$(reaches 22)
expect_acl_hit "filter a's permit-22 term fired"          "$SOCK" ok22 "$a22"
[ "$r" = yes ] && pass "a :22 packet reaches hostB (a permitted before b could deny)" || fail "22 blocked (b won?)"
[ "$(acl_hits "$SOCK" no22)" = "$b22" ] && pass "filter b's deny-22 NEVER fired (short-circuited by a)" || fail "b's deny-22 fired despite a's permit"

section "filter a's own deny :23 is terminal"
b=$(acl_hits "$SOCK" no23); r=$(reaches 23)
expect_acl_hit "filter a's deny-23 fired" "$SOCK" no23 "$b"
[ "$r" = no ] && pass "a :23 packet is dropped by filter a" || fail "23 leaked"

section "traffic a does NOT decide falls through to filter b"
b=$(acl_hits "$SOCK" no25); r=$(reaches 25)
expect_acl_hit "filter b's deny-25 fired (a had no matching term, fell through)" "$SOCK" no25 "$b"
[ "$r" = no ] && pass "a :25 packet is dropped by filter b" || fail "25 leaked"

section "traffic neither filter matches follows b's default (permit)"
r=$(reaches 80)
[ "$r" = yes ] && pass "a :80 packet reaches hostB (b default permit)" || fail "80 wrongly dropped"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi

finish
