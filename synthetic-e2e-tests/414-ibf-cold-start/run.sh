#!/usr/bin/env bash
# 414 — a forwarding group resolves its own next-hops (docs/DESIGN-IBF.md).
#
# This is the configuration page's own first example: static config, two
# upstreams, no BGP, no `neighbor` statements. It did not work.
#
# ARP is emitted only by the packet path, for a packet already being forwarded
# to an unresolved next-hop. A member whose next-hop has not resolved is judged
# DOWN; a down member is excluded from every bucket table; an excluded member
# receives no packets. Nothing ever asked, so on a cold boot every member stayed
# down for ever — with `fallback drop` the whole group dropped, and with
# `fallback fib` the intent silently collapsed onto whichever member the FIB
# happened to use. The same thing recurred every five minutes on a running box,
# when the dynamic neighbour entries aged out with no traffic to renew them.
#
# Labs 410 and 411 both hid this: 410 preloads static `neighbor` entries, and
# 411 has a BGP session to every next-hop, which resolves them as a side effect.
# This lab deliberately has NEITHER, and sends no traffic before asserting.
#
#   hostL 10.0.0.10 ─ e414l  teraplane  e414a ── upA 198.51.100.2
#                                   e414b ── upB 192.0.2.2
#   203.0.113.0/24 has NO route: with `fallback drop`, only live members carry it.
source "$(dirname "$0")/../lib/common.sh"
T=e414
SOCK="$RUNDIR/$T.sock"

section "Topology (no static neighbors, no BGP, nothing pre-resolved)"
nsadd $T-l; nsadd $T-a; nsadd $T-b
vlink ${T}l $T-l eth0; vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-a ip addr add 198.51.100.2/24 dev eth0
innns $T-b ip addr add 192.0.2.2/24 dev eth0
IMAC=$(cat /sys/class/net/${T}l/address)

# Capture the router's ARP on upstream A from BEFORE the daemon starts, so the
# question "did it ever ask?" is answered by the whole boot, not a window of it.
ARPCAP="$RUNDIR/arp-boot.pcap"
ip netns exec $T-a tcpdump -ln -i eth0 -w "$ARPCAP" "arp" >/dev/null 2>&1 & QARP=$!
sleep 0.5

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
    table main { }
}
forwarding {
    group upstreams {
        fallback drop;
        member up-a { next-hop 198.51.100.2; }
        member up-b { next-hop 192.0.2.2; }
    }
    policy lan {
        term rest { forward upstreams; }
    }
}
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "COLD BOOT: the members resolve themselves, with no traffic and no BGP"
# Nothing is sent through the router before this assertion. If the members come
# up, it is because the router asked for their MAC addresses on its own.
member_active() { # <member>
	rc "$SOCK" show forwarding 2>/dev/null | grep -qE "$1.*healthy.*active"
}
expect_eventually "up-a resolved its own next-hop and became active" 15 member_active up-a
expect_eventually "up-b resolved its own next-hop and became active" 15 member_active up-b

sleep 0.5; kill $QARP 2>/dev/null; wait $QARP 2>/dev/null
NREQ=$(tcpdump -nr "$ARPCAP" 2>/dev/null | grep -c "Request who-has 198.51.100.2" || true)
info "ARP requests for 198.51.100.2 seen on the wire: $NREQ"
[ "$NREQ" -ge 1 ] && pass "the router asked for its member's MAC without being prompted by traffic" \
	|| fail "the router never sent an ARP request: nothing can ever resolve the member"

section "and the neighbors really are learned, not assumed"
expect_show "the neighbor table holds the learned entry for up-a" "$SOCK" \
	"198.51.100.2.*reachable" -- show neighbors
expect_show "the neighbor table holds the learned entry for up-b" "$SOCK" \
	"192.0.2.2.*reachable" -- show neighbors

section "DATA PLANE: traffic now flows, and only because the members are live"
both_caps() {
	CAPA="$RUNDIR/a$1.pcap"; CAPB="$RUNDIR/b$1.pcap"
	ip netns exec $T-a tcpdump -ln -i eth0 -w "$CAPA" "ip and dst net 203.0.113.0/24" >/dev/null 2>&1 & QA=$!
	ip netns exec $T-b tcpdump -ln -i eth0 -w "$CAPB" "ip and dst net 203.0.113.0/24" >/dev/null 2>&1 & QB=$!
	sleep 0.6
}
end_caps() { sleep 0.6; kill $QA $QB 2>/dev/null; wait $QA $QB 2>/dev/null
	NA=$(tcpdump -nr "$CAPA" 2>/dev/null | grep -c "203.0.113" || true)
	NB=$(tcpdump -nr "$CAPB" 2>/dev/null | grep -c "203.0.113" || true); }
sendmany() { # <first-sport> <count>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='203.0.113.5')/TCP(sport=$1+i,dport=80,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}
both_caps 1; sendmany 20000 60; end_caps
info "60 flows: A=$NA B=$NB"
[ $((NA+NB)) -ge 50 ] && pass "traffic is forwarded through the self-resolved members" \
	|| fail "traffic was dropped: the group has nothing eligible (A=$NA B=$NB)"
[ "$NA" -gt 0 ] && [ "$NB" -gt 0 ] && pass "both members carry their share" \
	|| fail "one member took everything (A=$NA B=$NB)"

section "EXPIRY: a member whose neighbor entry is gone resolves itself again"
# A dynamic entry lives five minutes and is otherwise renewed only by traffic,
# so an idle group used to have every member go down together at that mark —
# and, being down, no traffic left to bring any of them back. Rather than wait
# out the timer, remove the entry the way expiry does: configure it as static
# and then withdraw it, which deletes it and flips its adjacencies back to
# incomplete. From here on nothing is sent through the router.
MACA=$(innns $T-a cat /sys/class/net/eth0/address)
rc "$SOCK" set routing neighbor 198.51.100.2 "$MACA" >/dev/null 2>&1
rc "$SOCK" commit >/dev/null 2>&1
expect_show "the entry is static while it is configured" "$SOCK" \
	"198.51.100.2.*static" -- show neighbors
EXPCAP="$RUNDIR/arp-expiry.pcap"
ip netns exec $T-a tcpdump -ln -i eth0 -w "$EXPCAP" "arp" >/dev/null 2>&1 & QE=$!
sleep 0.5
rc "$SOCK" delete routing neighbor 198.51.100.2 >/dev/null 2>&1
rc "$SOCK" commit >/dev/null 2>&1

expect_eventually "up-a is reachable again without any traffic to prompt it" 15 member_active up-a
sleep 0.5; kill $QE 2>/dev/null; wait $QE 2>/dev/null
NRE=$(tcpdump -nr "$EXPCAP" 2>/dev/null | grep -c "Request who-has 198.51.100.2" || true)
info "ARP requests after the entry was removed: $NRE"
[ "$NRE" -ge 1 ] && pass "the router re-asked for the MAC on its own" \
	|| fail "no ARP after the entry vanished: the member would stay down for ever"
expect_show "the entry is learned again, not static" "$SOCK" \
	"198.51.100.2.*reachable" -- show neighbors

section "and traffic still flows afterwards"
both_caps 2; sendmany 30000 40; end_caps
info "40 flows: A=$NA B=$NB"
[ $((NA+NB)) -ge 30 ] && pass "forwarding recovered after the neighbor entry was lost" \
	|| fail "traffic is being dropped after re-resolution (A=$NA B=$NB)"

section "the ARP the router emits is rate limited, not a flood"
# It is driven by a 250 ms health poll; asking four times a second per member
# would be a lot of packets for a group whose upstream is simply down.
innns $T-b ip link set eth0 down
FLOODCAP="$RUNDIR/arp-flood.pcap"
ip netns exec $T-a tcpdump -ln -i eth0 -w "$FLOODCAP" "arp" >/dev/null 2>&1 & QF=$!
sleep 6
kill $QF 2>/dev/null; wait $QF 2>/dev/null
NF=$(tcpdump -nr "$FLOODCAP" 2>/dev/null | grep -c "Request who-has" || true)
info "ARP requests from the router in 6s with everything resolved: $NF"
[ "$NF" -le 12 ] && pass "a resolved member is not re-ARPed on every poll ($NF in 6s)" \
	|| fail "the router is flooding ARP ($NF requests in 6s)"
innns $T-b ip link set eth0 up

finish
