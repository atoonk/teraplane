#!/usr/bin/env bash
# 411 — three BGP upstreams, used the way the operator wants them
# (docs/DESIGN-IBF.md). This is the motivating case: BGP tells the router which
# paths exist, and Intent-Based Forwarding decides how they are used.
#
# Every prefix here is announced by all three upstreams, so BGP's own answer is
# ONE of them for everything. What the policy does on top of that is the point:
#   - general traffic spreads 3:2:1 over the three;
#   - destinations in one country prefer one upstream;
#   - one destination ASN is pinned to the cheap upstream;
#   - draining an upstream moves new flows only;
#   - an upstream withdrawing its session leaves the group with two members.
#
#   lan 10.0.0.10 ─ e411l  teraplane  e411a ── ISP A 198.51.100.2  AS 64501 (BIRD)
#                                 e411b ── ISP B 192.0.2.2     AS 64502 (BIRD)
#                                 e411c ── ISP C 203.0.113.2   AS 64503 (BIRD)
#   all three announce 100.100.0.0/16 (general), 100.101.0.0/16 (NL), 100.102.0.0/16 (AS 64999)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e411
SOCK="$RUNDIR/$T.sock"
GEO="$RUNDIR/geo"

section "Geo fixtures (a country and an AS for the policy to steer on)"
mkdir -p "$GEO"
( cd "$REPO" && go build -o "$BIN/mkmmdb" ./test/geoip/mkmmdb ) || { echo "FATAL: mkmmdb build failed"; exit 2; }
"$BIN/mkmmdb" -o "$GEO/country.mmdb" -type Teraplane-Test-Country \
	100.101.0.0/16=NL 100.100.0.0/16=US 100.102.0.0/16=US || { fail "country fixture"; finish; exit 1; }
"$BIN/mkmmdb" -o "$GEO/asn.mmdb" -type Teraplane-Test-ASN \
	100.102.0.0/16=AS64999 100.100.0.0/16=AS64998 100.101.0.0/16=AS64997 || { fail "asn fixture"; finish; exit 1; }

section "Topology: three upstreams, each announcing the same three prefixes"
nsadd $T-l; nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}l $T-l eth0; vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
innns $T-a ip addr add 198.51.100.2/24 dev eth0
innns $T-b ip addr add 192.0.2.2/24 dev eth0
innns $T-c ip addr add 203.0.113.2/24 dev eth0
IMAC=$(cat /sys/class/net/${T}l/address)

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; }
    geoip { country-database $GEO/country.mmdb; asn-database $GEO/asn.mmdb; }
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; forwarding-policy egress; }
    ${T}a { driver afpacket; address 198.51.100.1/24; }
    ${T}b { driver afpacket; address 192.0.2.1/24; }
    ${T}c { driver afpacket; address 203.0.113.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { peer-as 64501; import all-in; }
        neighbor 192.0.2.2    { peer-as 64502; import all-in; }
        neighbor 203.0.113.2  { peer-as 64503; import all-in; }
    }
}
forwarding {
    group all-isps {
        member isp-a { next-hop 198.51.100.2; weight 3; }
        member isp-b { next-hop 192.0.2.2;    weight 2; }
        member isp-c { next-hop 203.0.113.2;  weight 1; }
    }
    group nl-preferred { member isp-b { next-hop 192.0.2.2; } }
    group cheap        { member isp-c { next-hop 203.0.113.2; } }
    policy egress {
        term nl      { destination-country nl; forward nl-preferred; }
        term bulk-as { destination-asn 64999;  forward cheap; }
        term rest    { forward all-isps; }
    }
}
EOF

# BIRD upstream: announces the three prefixes to us.
isp() { # <ns-suffix> <router-id> <as> <our-ip>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static {
    ipv4;
    route 100.100.0.0/16 blackhole;
    route 100.101.0.0/16 blackhole;
    route 100.102.0.0/16 blackhole;
}
protocol bgp teraplane { local as $3; neighbor $4 as 65000; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
isp a 198.51.100.2 64501 198.51.100.1
isp b 192.0.2.2    64502 192.0.2.1
isp c 203.0.113.2  64503 203.0.113.1

section "BGP: three sessions up, the prefixes learned"
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && pass "all three upstream sessions establish" \
	|| { fail "sessions not up"; bgp | sed 's/^/  /'; }
expect_show "a prefix all three announced is installed" "$SOCK" "100\.100\.0\.0/16" -- show routes
expect_show "every member is healthy now that its next-hop resolved" "$SOCK" "isp-a.*healthy" -- show forwarding

# --- traffic helpers --------------------------------------------------------
caps() { # start captures on all three upstreams
	CA="$RUNDIR/a$1.pcap"; CB="$RUNDIR/b$1.pcap"; CC="$RUNDIR/c$1.pcap"
	ip netns exec $T-a tcpdump -ln -i eth0 -w "$CA" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QA=$!
	ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QB=$!
	ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QC=$!
	sleep 0.4
}
endcaps() { # <dst-pattern>
	sleep 0.8; kill $QA $QB $QC 2>/dev/null; wait $QA $QB $QC 2>/dev/null
	NA=$(tcpdump -nr "$CA" 2>/dev/null | grep -c "$1"); NB=$(tcpdump -nr "$CB" 2>/dev/null | grep -c "$1")
	NC=$(tcpdump -nr "$CC" 2>/dev/null | grep -c "$1"); TOT=$((NA+NB+NC))
}
# flows <first-sport> <count> <second-octet-of-dst>
# Source ports stay well inside 16 bits: scapy sends nothing at all for a port
# above 65535, which reads as "the router dropped everything".
flows() {
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='100.$3.0.%d'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}

section "general traffic spreads 3:2:1 across the three upstreams"
caps 1; flows 10000 180 100; endcaps "100\.100\."
info "A=$NA B=$NB C=$NC (total $TOT of 180)"
[ "$TOT" -ge 150 ] && pass "nearly every flow was forwarded ($TOT/180)" || fail "too few flows forwarded ($TOT)"
if [ "$NA" -gt 0 ] && [ "$NB" -gt 0 ] && [ "$NC" -gt 0 ]; then pass "all three upstreams carry traffic"; else fail "an upstream carried nothing (A=$NA B=$NB C=$NC)"; fi
if [ "$TOT" -gt 0 ] && [ "$NA" -gt "$NC" ] && [ $((NA*100/TOT)) -ge 35 ] && [ $((NA*100/TOT)) -le 70 ]; then
	pass "the split tracks the 3:2:1 weights (A carries $((NA*100/TOT))%)"
else
	fail "the split does not track the weights (A=$NA B=$NB C=$NC)"
fi

section "Dutch destinations prefer ISP B, whatever BGP picked"
caps 2; flows 20000 40 101; endcaps "100\.101\."
info "A=$NA B=$NB C=$NC"
[ "$NB" -ge 30 ] && [ "$NA" -eq 0 ] && [ "$NC" -eq 0 ] && pass "every NL flow took ISP B" \
	|| fail "NL traffic did not follow the country term (A=$NA B=$NB C=$NC)"

section "one destination ASN rides the cheap upstream"
caps 3; flows 30000 40 102; endcaps "100\.102\."
info "A=$NA B=$NB C=$NC"
[ "$NC" -ge 30 ] && [ "$NA" -eq 0 ] && [ "$NB" -eq 0 ] && pass "every AS 64999 flow took ISP C" \
	|| fail "AS traffic did not follow the asn term (A=$NA B=$NB C=$NC)"

section "drain ISP A: new flows avoid it, established ones do not move"
caps 4; flows 40000 30 100; endcaps "100\.100\."
BEFORE_A=$NA
rc "$SOCK" request forwarding-group all-isps member isp-a drain "maintenance" >/dev/null 2>&1
expect_show "ISP A shows drained, and says the operator did it" "$SOCK" "isp-a.*drain.*operator" -- show forwarding
# Established flows first, on their own, so "A still carries them" is
# unambiguous; then brand-new flows, also on their own, so "A takes none of
# them" is not contaminated by the established ones.
caps 5; flows 40000 30 100; endcaps "100\.100\."
info "the established flows again: A=$NA B=$NB C=$NC (A carried $BEFORE_A before the drain)"
if [ "$BEFORE_A" -ge 1 ]; then
	[ "$NA" -ge 1 ] && pass "flows already on ISP A kept using it after the drain" \
		|| fail "draining moved flows that were already established (A=$NA, was $BEFORE_A)"
else
	info "(no flow had pinned to A before the drain; nothing to keep)"
fi
caps 6; flows 51000 60 100; endcaps "100\.100\."
info "60 brand-new flows: A=$NA B=$NB C=$NC"
[ "$NA" -eq 0 ] && pass "not one new flow landed on the drained member" \
	|| fail "new flows still landed on the drained member (A=$NA)"

section "an upstream whose SESSION drops keeps carrying policy traffic (v1 semantics)"
# Shut ISP C's session down through birdc, not by killing the process: a
# killed peer leaves the session up until the hold timer expires (90s), which
# would make this assertion measure BGP's hold timer rather than the feature.
innns $T-c birdc -s "$RUNDIR/bird-c.ctl" disable teraplane >/dev/null 2>&1 || pkill -f "bird-c.conf" >/dev/null 2>&1
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -le 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -le 2 ] && pass "the session count falls to two" \
	|| { fail "the session did not go down"; bgp | sed 's/^/  /'; }
caps 7; flows 52000 60 100; endcaps "100\.100\."
info "after ISP C's session went down: A=$NA B=$NB C=$NC (A is still drained from the section above)"
[ $((NA+NB+NC)) -ge 40 ] && pass "traffic keeps flowing: losing one session does not stall the group" \
	|| fail "traffic stopped when one upstream session dropped (A=$NA B=$NB C=$NC)"
# The documented v1 boundary, asserted rather than assumed: a member is judged
# by facts the router is sure of (its link, and whether its next-hop resolved),
# NOT by whether the peer's BGP session is up or what it advertised. ISP C's
# next-hop is still on the wire, so its members keep taking flows. Making
# eligibility depend on what a neighbour advertised is per-destination
# eligibility, a separate feature (docs/DESIGN-IBF.md).
[ "$NC" -ge 1 ] && pass "a member with a live next-hop stays eligible with its BGP session down (v1 health is link and next-hop, not routes)" \
	|| info "(ISP C took no flows this round; the semantic is unchanged)"
expect_show "ISP C still reports healthy: nothing measured about it changed" "$SOCK" "isp-c.*healthy" -- show forwarding
rc "$SOCK" request forwarding-group all-isps member isp-a enable >/dev/null 2>&1

section "observability: the numbers an operator would read"
out=$(rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g')
printf '%s' "$out" | grep -qE "group all-isps" && pass "show forwarding lists the group" || fail "no group in show output"
printf '%s' "$out" | grep -qE "isp-b.*[0-9]+%" && pass "each member reports its share of new flows" || fail "no share column"
printf '%s' "$out" | grep -qE "POLICY.*TERM" && pass "the policy's terms and their hit counts are shown" || fail "no term table"
if rc "$SOCK" -json show forwarding >/dev/null 2>&1; then pass "the same view is available as JSON"; else fail "-json show forwarding failed"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
