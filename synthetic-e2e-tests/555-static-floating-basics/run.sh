#!/usr/bin/env bash
# 555 - Floating static routes, IPv4 and IPv6: the backup group takes over when
# the primary's interface is gone and gives back, a more specific route always
# wins over a floating covering one, and a floating default follows the same
# rule for what nothing else covers.
#
#   [client 10.9.0.2 2001:db8:9::2] -- e555c
#        Teraplane  e555a (bridge bd, irb.10 10.0.0.1/24 2001:db8::1/64) -- eth0 [peer p: 10.0.0.2 2001:db8::2
#                   e555b 10.0.1.1/24 2001:db8:1::1/64 ---------------------- eth1        10.0.1.2 2001:db8:1::2]
#
#   203.0.113.0/24      { next-hop 10.0.0.2;  next-hop 10.0.1.2 distance 30; }   floating
#   203.0.113.128/25    { next-hop 10.0.1.2; }                                   more specific, backup link
#   0.0.0.0/0           { next-hop 10.0.0.2 distance 200; next-hop 10.0.1.2 distance 250; }
#   and the same in IPv6: 2001:db8:100::/48, 2001:db8:100:8000::/49, ::/0.
#
# The peer holds 203.0.113.1, 203.0.113.129, 198.18.0.1 and their IPv6
# counterparts on lo, and counts the echo requests that come in on each link.
source "$(dirname "$0")/../lib/common.sh"
T=e555
SOCK="$RUNDIR/$T.sock"
F4=203.0.113.0/24 F6=2001:db8:100::/48
IN4=203.0.113.1 IN6=2001:db8:100::1           # covered by the floating route only
SP4=203.0.113.129 SP6=2001:db8:100:8000::1    # covered by the more specific route
DF4=198.18.0.1 DF6=2001:db8:200::1            # covered by the floating default only

section "Topology"
nsadd $T-c
nsadd $T-p
vlink ${T}c $T-c eth0
vlink ${T}a $T-p eth0
vlink ${T}b $T-p eth1
innns $T-c ip addr add 10.9.0.2/24 dev eth0
innns $T-c ip -6 addr add 2001:db8:9::2/64 dev eth0 nodad
innns $T-c ip route add default via 10.9.0.1
innns $T-c ip -6 route add default via 2001:db8:9::1
innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 10.0.1.2/24 dev eth1
innns $T-p ip -6 addr add 2001:db8::2/64 dev eth0 nodad
innns $T-p ip -6 addr add 2001:db8:1::2/64 dev eth1 nodad
for a in $IN4 $SP4 $DF4; do innns $T-p ip addr add $a/32 dev lo; done
for a in $IN6 $SP6 $DF6; do innns $T-p ip -6 addr add $a/128 dev lo; done
# Answers leave by eth1, whichever link a ping came in on: which link Teraplane
# forwards on is what is counted.
innns $T-p ip route add 10.9.0.0/24 via 10.0.1.1
innns $T-p ip -6 route add 2001:db8:9::/64 via 2001:db8:1::1
for d in eth0 eth1; do
	innns $T-p tc qdisc add dev $d ingress
	innns $T-p tc filter add dev $d ingress protocol ip u32 match ip protocol 1 0xff action ok
	# ICMPv6 echo requests only (type 128, the first byte after the fixed
	# header): neighbor discovery is ICMPv6 too, and goes out both links.
	innns $T-p tc filter add dev $d ingress protocol ipv6 u32 match ip6 protocol 58 0xff match u8 128 0xff at 40 action ok
done
conf() {
	cat <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.9.0.1/24; address 2001:db8:9::1/64; }
    ${T}a { driver afpacket; bridge-domain bd; }
    ${T}b { driver afpacket; address 10.0.1.1/24; address 2001:db8:1::1/64; }
    irb { unit 10 { address 10.0.0.1/24; address 2001:db8::1/64; } }
}
bridge-domains { bd { $1 mac 02:00:00:55:40:01; } }
routing {
    table main {
        route $F4 { next-hop 10.0.0.2; next-hop 10.0.1.2 distance 30; }
        route 203.0.113.128/25 { next-hop 10.0.1.2; }
        route 0.0.0.0/0 { next-hop 10.0.0.2 distance 200; next-hop 10.0.1.2 distance 250; }
        route $F6 { next-hop 2001:db8::2; next-hop 2001:db8:1::2 distance 30; }
        route 2001:db8:100:8000::/49 { next-hop 2001:db8:1::2; }
        route ::/0 { next-hop 2001:db8::2 distance 200; next-hop 2001:db8:1::2 distance 250; }
    }
}
EOF
}
conf "l3-interface irb.10;" >"$RUNDIR/teraplane.conf"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

# rib_static <prefix>: "<distance> <next-hop> <status>" of its static candidate
rib_static() {
	rc "$SOCK" -json show rib 2>/dev/null | python3 -c '
import json, sys
for e in json.load(sys.stdin) or []:
    if e["prefix"] == sys.argv[1] and e["source"] == "static":
        print(e["distance"], e.get("nextHop", ""), e["status"])' "$1"
}
rib_is() { [ "$(rib_static "$1")" = "$2" ]; }
# fib_has <prefix> <next-hop>: the FIB holds the prefix itself through that
# next hop. The floating defaults use the same next hops as the floating
# /24 and /48, so pings alone would pass with those two missing from the FIB.
fib_has() {
	local o
	o=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g') || return 1
	grep -E "^${1//./\\.} +${2//./\\.} " <<<"$o" >/dev/null
}
# icmp_on <dev> <ip|ipv6>: echo requests of that family in on dev so far.
# "protocol ip " with its space: "protocol ip" alone matches ipv6 too.
icmp_on() { innns $T-p tc -s filter show dev "$1" ingress | awk -v p="protocol $2 " 'index($0, p) { f = 1 } f && /Sent/ { print $4; exit }' | grep . || echo 0; }
# reaches <4|6> <dst> <eth0|eth1> "<what>": the client's pings to dst arrive on that link only
reaches() {
	local fam=$1 dst=$2 on=$3 other=eth0 p=ip b0 b1 a0 a1
	[ "$on" = eth0 ] && other=eth1
	[ "$fam" = 6 ] && p=ipv6
	b0=$(icmp_on "$on" $p); b1=$(icmp_on "$other" $p)
	if [ "$fam" = 6 ]; then expect_ping6 "$4: the client reaches $dst" $T-c "$dst"; else expect_ping "$4: the client reaches $dst" $T-c "$dst"; fi
	a0=$(($(icmp_on "$on" $p) - b0)); a1=$(($(icmp_on "$other" $p) - b1))
	[ "$a0" -gt 0 ] && [ "$a1" -eq 0 ] && pass "$4: by $on only ($a0, $a1 by $other)" || fail "$4: $a0 by $on, $a1 by $other"
}
check_all() { # check_all <primary link> <floating distance> <floating next hop v4> <v6> <default distance> <what>
	expect_eventually "$6: $F4 is static at $2 via $3" 10 rib_is $F4 "$2 $3 active"
	expect_eventually "$6: $F6 is static at $2 via $4" 10 rib_is $F6 "$2 $4 active"
	expect_eventually "$6: 0.0.0.0/0 is static at $5" 10 rib_is 0.0.0.0/0 "$5 $3 active"
	expect_eventually "$6: ::/0 is static at $5" 10 rib_is ::/0 "$5 $4 active"
	expect_eventually "$6: the FIB has $F4 via $3" 10 fib_has $F4 "$3"
	expect_eventually "$6: the FIB has $F6 via $4" 10 fib_has $F6 "$4"
	reaches 4 $IN4 "$1" "$6 v4 floating"
	reaches 6 $IN6 "$1" "$6 v6 floating"
	reaches 4 $SP4 eth1 "$6 v4 more specific"
	reaches 6 $SP6 eth1 "$6 v6 more specific"
	reaches 4 $DF4 "$1" "$6 v4 default"
	reaches 6 $DF6 "$1" "$6 v6 default"
}

section "the primary's interface present: the primary group is every floating route"
check_all eth0 1 10.0.0.2 2001:db8::2 200 "primary"

section "irb.10 unbound by a commit: the backup group takes over, the more specific routes stay"
expect_ok "unbind irb.10" rc "$SOCK" delete bridge-domains bd l3-interface
expect_ok "commit" rc "$SOCK" commit
check_all eth1 30 10.0.1.2 2001:db8:1::2 250 "backup"

section "irb.10 bound again: the primary group is back"
expect_ok "bind irb.10" rc "$SOCK" set bridge-domains bd l3-interface irb.10
expect_ok "commit" rc "$SOCK" commit
check_all eth0 1 10.0.0.2 2001:db8::2 200 "primary again"

if [ "$FAIL" -gt 0 ]; then
	rc "$SOCK" show rib 2>&1 | sed 's/^/    rib: /'
	rc "$SOCK" show routes 2>&1 | sed 's/^/    fib: /'
fi
finish
