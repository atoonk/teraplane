#!/usr/bin/env bash
# 413 — a GRE tunnel as a forwarding-group member (docs/DESIGN-IBF.md).
#
# The configuration page says a member "takes either a next-hop address or an
# interface naming a GRE or WireGuard tunnel", and validation accepts GRE. It
# did not work: every tunnel member was resolved through the USERSPACE tunnel
# path (WireGuard/Tailscale, where the terminator picks the peer from the
# packet's own destination and the adjacency is a placeholder). GRE instead owns
# a pair of midchain adjacencies that prepend the outer IP + GRE header. A GRE
# member got an adjacency whose port was the unset 0xffff, so every packet
# panicked its worker, the traffic vanished, and the member's counters still
# reported it as forwarded — a silent blackhole that every status command called
# healthy.
#
# The destination has NO ROUTE in teraplane. Only the forwarding policy can put it
# anywhere, so "the ping came back" cannot be routing quietly doing the work.
#
#   hostL 10.0.0.10 ─ e413a  teraplane (gre0) ═══ GRE over 192.168.100.0/24 ═══ (kernel gre1) peer: inner 10.1.0.1
source "$(dirname "$0")/../lib/common.sh"
T=e413
SOCK="$RUNDIR/$T.sock"

modprobe ip_gre 2>/dev/null || true

section "Topology (a kernel GRE peer; no route to the inner network)"
nsadd $T-ha; nsadd $T-l
vlink ${T}a $T-ha eth0        # the LAN host, behind teraplane
vlink ${T}u $T-l  ueth        # the underlay, to the kernel GRE peer
innns $T-ha ip addr add 10.0.0.10/24 dev eth0
innns $T-ha ip route add default via 10.0.0.1
innns $T-l ip addr add 192.168.100.2/24 dev ueth
innns $T-l ip tunnel add gre1 mode gre local 192.168.100.2 remote 192.168.100.1 ttl 64 2>/dev/null
innns $T-l ip addr add 10.1.0.1/24 dev gre1
innns $T-l ip link set gre1 up
innns $T-l ip route add 10.0.0.0/24 dev gre1
innns $T-l sysctl -qw net.ipv4.conf.all.rp_filter=0 2>/dev/null
PMAC=$(innns $T-l cat /sys/class/net/ueth/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; }
}
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; forwarding-policy lan; }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
    gre0  { tunnel { source 192.168.100.1; destination 192.168.100.2; } }
}
routing {
    table main { }
    neighbor 192.168.100.2 $PMAC;
}
forwarding {
    group viavpn {
        fallback drop;
        member vpn { interface gre0; }
    }
    policy lan {
        term tun { destination 10.1.0.0/24; forward viavpn; }
        term rest { forward fib; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "the GRE member is programmed and reports itself usable"
expect_show "the member names the tunnel interface" "$SOCK" "vpn.*gre0" -- show forwarding
expect_show "a tunnel member has no next-hop to resolve, so it is healthy" \
	"$SOCK" "vpn.*gre0.*healthy.*active" -- show forwarding

section "the destination is reachable ONLY through the policy"
out=$(rc "$SOCK" show routes 2>/dev/null | grep -c "10.1.0.0/24" || true)
[ "$out" -eq 0 ] && pass "the routing table has no route to 10.1.0.0/24" \
	|| fail "10.1.0.0/24 is routed; this lab could pass without the policy"

section "DATA PLANE: packets leave GRE-encapsulated on the underlay"
CAP="$RUNDIR/underlay.pcap"
# Only what the ROUTER sent: the return direction is the kernel peer's GRE and
# would inflate the count the member's own counter is checked against below.
ip netns exec $T-l tcpdump -ln -i ueth -w "$CAP" "proto 47 and src 192.168.100.1" >/dev/null 2>&1 & QP=$!
# A full second: the counter check below compares the member's own count to
# what reached the wire, so a packet missed by a still-starting tcpdump would
# read as a lying counter.
sleep 1.0
innns $T-ha ping -c4 -i0.3 -W2 10.1.0.1 >/dev/null 2>&1; PINGRC=$?
sleep 0.6; kill $QP 2>/dev/null; wait $QP 2>/dev/null
NGRE=$(tcpdump -nr "$CAP" 2>/dev/null | grep -c "GRE" || true)
info "GRE packets seen on the underlay: $NGRE"
[ "$NGRE" -ge 4 ] && pass "traffic left through the tunnel, GRE-encapsulated ($NGRE packets)" \
	|| fail "no GRE on the wire: the member did not encapsulate ($NGRE)"
[ "$PINGRC" -eq 0 ] && pass "the ping completed end to end through the GRE member" \
	|| fail "the ping did not complete (rc=$PINGRC)"

section "no worker panicked"
PAN=$(rc "$SOCK" show counters 2>/dev/null | grep -iE "^\s*PANICS" | awk '{print $2}')
PAN=${PAN:-0}
info "recovered panics: $PAN"
[ "$PAN" -eq 0 ] && pass "no recovered panics" \
	|| fail "$PAN recovered panics: the member is faulting per packet"

section "the counters describe what actually happened"
MP=$(rc "$SOCK" show forwarding -json 2>/dev/null |
	python3 -c "import json,sys; d=json.load(sys.stdin); print(sum(m['packets'] for g in d.get('groups',[]) for m in g.get('members',[])))" 2>/dev/null)
MP=${MP:-0}
info "the member counted $MP packets; $NGRE left on the wire"
[ "$MP" -ge 4 ] && pass "the member counted the packets it was given ($MP)" \
	|| fail "the member counted $MP packets after 4 pings left through it"
# The assertion that matters: the counter must agree with the wire. A member
# reporting traffic it did not actually put on the wire is the exact shape of
# the GRE defect — the packets were counted, then vanished.
[ "$NGRE" -ge "$MP" ] && pass "every packet the member counted really reached the wire ($NGRE >= $MP)" \
	|| fail "the member claims $MP packets but only $NGRE left the box: counters are lying"

section "explain names the tunnel member"
out=$(rc "$SOCK" explain forwarding ${T}a 10.0.0.10 10.1.0.5 tcp 443 -sport 1234 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
printf '%s' "$out" | grep -q "term tun" && pass "explain names the matching term" \
	|| fail "explain did not name the term: $out"
printf '%s' "$out" | grep -q "vpn" && pass "explain names the GRE member" \
	|| fail "explain did not name the member: $out"

section "a plain interface is not a tunnel, and is refused"
# The outer guard for the defect this lab exists for: the datapath can only
# build a member handle for a tunnel it knows how to encapsulate into, so a
# member naming anything else must be refused at commit rather than resolved
# into an adjacency that does not describe a path.
cat >"$RUNDIR/bad.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; forwarding-policy lan; }
    ${T}u { driver afpacket; address 192.168.100.1/24; }
}
routing { table main { } }
forwarding {
    group viavpn { member vpn { interface ${T}u; } }
    policy lan { term rest { forward viavpn; } }
}
EOF
expect_reject_config "a non-tunnel interface is refused as a member target" \
	"$RUNDIR/bad.conf" "not a GRE or wireguard tunnel"

finish
