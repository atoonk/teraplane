#!/usr/bin/env bash
# 417 — eligibility is answered by LONGEST PREFIX MATCH, and several peers
# announcing one prefix spread by weight (docs/DESIGN-IBF.md, F2).
#
# Two rules meet here, and the second one surprises people:
#
#   1. Multipath. When several peers announce the same prefix, every one of
#      them is eligible for it and the group's weights decide the split. This is
#      not best-path: whichever path won selection in the RIB is irrelevant, and
#      that is the whole point of Intent-Based Forwarding.
#
#   2. Longest prefix match, strictly. A destination's eligibility is the mask
#      of the MOST SPECIFIC prefix covering it, not the union of every prefix
#      that covers it. So a peer announcing 100.100.128.0/17 is the only member
#      eligible for 100.100.200.5 — even though two other peers announce
#      100.100.0.0/16, which also covers it. That mirrors what forwarding
#      actually follows, and it means a member whose only path to a destination
#      is less specific than someone else's is not a candidate for it.
#
# Both are asserted on the wire, and again for IPv6.
#
#   lan 10.0.0.10 ── e417l  teraplane  e417x ── (one IX segment) ── ISP A 198.51.100.2  AS 64501  weight 60
#                     2001:db8::10                              ISP B 198.51.100.3  AS 64502  weight 30
#                                                               ISP C 198.51.100.4  AS 64503  weight 40
#   A and C announce 100.100.0.0/16      (and 2001:db8:100::/48)
#   B announces      100.100.128.0/17    (and 2001:db8:100:8000::/49)
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e417
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology: one IX segment, a covering prefix and a more specific one"
nsadd $T-l; nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0
innns $T-l ip -6 addr add 2001:db8::10/64 dev eth0 nodad
innns $T-l ip route add default via 10.0.0.1
innns $T-l ip -6 route add default via 2001:db8::1
IMAC=$(cat /sys/class/net/${T}l/address)

ip link del $BR 2>/dev/null
ip link add $BR type bridge; ip link set $BR up
_LINK+=("$BR")
ixport() { # <root-if> <ns> <v4/len> <v6/len>
	vlink "$1" "$2" eth0
	ip link set "$1" master $BR
	innns "$2" ip addr add "$3" dev eth0
	innns "$2" ip -6 addr add "$4" dev eth0 nodad
}
ip link del ${T}x 2>/dev/null
ip link add ${T}x type veth peer name ${T}xb
ip link set ${T}x up; ip link set ${T}xb up; ip link set ${T}xb master $BR
ethtool -K ${T}x tx off rx off >/dev/null 2>&1
_LINK+=("${T}x")
ixport ${T}a $T-a 198.51.100.2/24 2001:db8:1::2/64
ixport ${T}b $T-b 198.51.100.3/24 2001:db8:1::3/64
ixport ${T}c $T-c 198.51.100.4/24 2001:db8:1::4/64

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; flows { enable; } }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64; forwarding-policy egress; }
    ${T}x { driver afpacket; address 198.51.100.1/24; address 2001:db8:1::1/64; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
        neighbor 198.51.100.2 { name transit-a; peer-as 64501; import all-in; }
        neighbor 198.51.100.3 { name transit-b; peer-as 64502; import all-in; }
        neighbor 198.51.100.4 { name transit-c; peer-as 64503; import all-in; }
        neighbor 2001:db8:1::2 { name transit-a6; peer-as 64501; import all-in; }
        neighbor 2001:db8:1::3 { name transit-b6; peer-as 64502; import all-in; }
        neighbor 2001:db8:1::4 { name transit-c6; peer-as 64503; import all-in; }
    }
}
forwarding {
    group all-isps {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 60; }
        member isp-b { next-hop 198.51.100.3; weight 30; }
        member isp-c { next-hop 198.51.100.4; weight 40; }
    }
    group all-isps6 {
        bgp-eligibility;
        member isp-a6 { next-hop 2001:db8:1::2; weight 60; }
        member isp-b6 { next-hop 2001:db8:1::3; weight 30; }
        member isp-c6 { next-hop 2001:db8:1::4; weight 40; }
    }
    policy egress {
        term v6 { destination 2001:db8:100::/44; forward all-isps6; }
        term rest { forward all-isps; }
    }
}
EOF

# birdcfg <suffix> <router-id> <as> <v4-prefix> <v6-prefix>
birdcfg() {
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route $4 blackhole; }
protocol static s6 { ipv6; route $5 blackhole; }
protocol bgp tera4 { local as $3; neighbor 198.51.100.1 as 65000;
                     ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp teraplane6 { local as $3; neighbor 2001:db8:1::1 as 65000;
                     ipv6 { import all; export where source = RTS_STATIC; }; }
EOF
}
birdcfg a 198.51.100.2 64501 100.100.0.0/16   2001:db8:100::/48
birdcfg b 198.51.100.3 64502 100.100.128.0/17 2001:db8:100:8000::/49
birdcfg c 198.51.100.4 64503 100.100.0.0/16   2001:db8:100::/48
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-l ping6 -c1 -W1 2001:db8::1 >/dev/null 2>&1
for p in a b c; do
	innns "$T-$p" bird -f -c "$RUNDIR/bird-$p.conf" -s "$RUNDIR/bird-$p.ctl" >"$RUNDIR/bird-$p.log" 2>&1 & _PIDS+=($!)
done

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fwd() { rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
xpl() { rc "$SOCK" explain forwarding ${T}l 10.0.0.10 "$1" tcp 443 -sport "${2:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
xpl6() { rc "$SOCK" explain forwarding ${T}l 2001:db8::10 "$1" tcp 443 -sport "${2:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
sessions() { bgp | grep -cE 'ESTABLISHED'; }
elig_is() { fwd | grep -qE "$1[[:space:]].*[[:space:]]$2[[:space:]]"; }

section "all six sessions up, every member holding the paths its peer announces"
for i in $(seq 1 90); do [ "$(sessions)" -ge 6 ] && break; sleep 0.5; done
[ "$(sessions)" -ge 6 ] && pass "six sessions established (three peers, both families)" \
	|| { fail "sessions not up"; bgp | sed 's/^/  /'; }
for m in isp-a isp-b isp-c isp-a6 isp-b6 isp-c6; do
	expect_eventually "$m holds paths" 30 elig_is $m partial
done

caps() {
	CA="$RUNDIR/a$1.pcap"; CB="$RUNDIR/b$1.pcap"; CC="$RUNDIR/c$1.pcap"
	ip netns exec $T-a tcpdump -ln -i eth0 -w "$CA" "dst net 100.100.0.0/16 or dst net 2001:db8:100::/44" >/dev/null 2>&1 & QA=$!
	ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" "dst net 100.100.0.0/16 or dst net 2001:db8:100::/44" >/dev/null 2>&1 & QB=$!
	ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" "dst net 100.100.0.0/16 or dst net 2001:db8:100::/44" >/dev/null 2>&1 & QC=$!
	sleep 0.6
}
endcaps() { # <dst-pattern>
	sleep 0.8; kill $QA $QB $QC 2>/dev/null; wait $QA $QB $QC 2>/dev/null
	f() { tcpdump -nr "$1" 2>/dev/null | grep "$2" | grep -oE "(10\.0\.0\.10\.[0-9]+|2001:db8::10\.[0-9]+)" | sort -u | wc -l; }
	NA=$(f "$CA" "$1"); NB=$(f "$CB" "$1"); NC=$(f "$CC" "$1"); TOT=$((NA+NB+NC))
}
flows() { # <first-sport> <count> <dst-prefix, e.g. 100.100.1.>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='$3%d'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}
flows6() { # <first-sport> <count> <dst-prefix, e.g. 2001:db8:100::>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IPv6(src='2001:db8::10',dst='$3%x'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}

section "MULTIPATH: two peers announce the covering prefix, and both carry it"
out=$(xpl 100.100.1.5)
printf '%s' "$out" | grep -q "isp-b" && printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain: ISP B has no path to a destination outside its /17" \
	|| { fail "explain did not exclude B"; printf '%s\n' "$out" | sed 's/^/  /'; }
caps 1; flows 10000 200 "100.100.1."; endcaps "100.100.1"
info "covering prefix: A=$NA B=$NB C=$NC of $TOT"
[ "$TOT" -ge 170 ] && pass "the flows were forwarded ($TOT/200)" || fail "flows lost ($TOT/200)"
[ "$NB" -eq 0 ] && pass "ISP B, which does not announce this destination, took none" \
	|| fail "ISP B took $NB flows to a destination it has no path to"
[ "$NA" -ge 1 ] && [ "$NC" -ge 1 ] && pass "both peers announcing it carry it: this is multipath, not best-path" \
	|| fail "one of the two equal announcers was not used (A=$NA C=$NC)"
# 60 and 40 renormalise to 60% and 40% over the two eligible members.
if [ "$TOT" -gt 0 ]; then
	SHARE=$((NA * 100 / TOT))
	info "ISP A took ${SHARE}% (60 of 60+40 = 60%)"
	[ "$SHARE" -ge 48 ] && [ "$SHARE" -le 72 ] && pass "the split follows the configured weights" \
		|| fail "A took ${SHARE}%, expected about 60%"
fi

section "LONGEST PREFIX MATCH: inside the /17, only its announcer is eligible"
out=$(xpl 100.100.200.5)
printf '%s' "$out" | grep -q "takes isp-b" \
	&& pass "explain: the flow takes ISP B, the only announcer of the covering /17" \
	|| { fail "explain did not pick the more specific prefix's member"; printf '%s\n' "$out" | sed 's/^/  /'; }
printf '%s' "$out" | grep -q "isp-a" && printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain: A's less specific /16 does NOT make it eligible here" \
	|| { fail "the /16 leaked into the /17's answer"; printf '%s\n' "$out" | sed 's/^/  /'; }
caps 2; flows 11000 200 "100.100.200."; endcaps "100.100.200"
info "more specific prefix: A=$NA B=$NB C=$NC of $TOT"
[ "$TOT" -ge 170 ] && pass "the flows were forwarded ($TOT/200)" || fail "flows lost ($TOT/200)"
[ "$NA" -eq 0 ] && [ "$NC" -eq 0 ] \
	&& pass "no flow took a member whose only path here is the less specific one" \
	|| fail "the /16's members took flows inside the /17 (A=$NA C=$NC)"
[ "$NB" -ge 170 ] && pass "every flow went to the /17's announcer" || fail "ISP B took only $NB"

section "the same two rules for IPv6"
out=$(xpl6 2001:db8:100::5)
printf '%s' "$out" | grep -q "isp-b6" && printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain: outside its /49, ISP B has no IPv6 path" \
	|| { fail "explain did not exclude B6"; printf '%s\n' "$out" | sed 's/^/  /'; }
caps 3; flows6 12000 200 "2001:db8:100::"; endcaps "2001:db8:100:"
info "v6 covering prefix: A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -eq 0 ] && [ "$NA" -ge 1 ] && [ "$NC" -ge 1 ] \
	&& pass "IPv6 multipath: both announcers carry it, the third does not" \
	|| fail "IPv6 multipath did not hold (A=$NA B=$NB C=$NC)"
caps 4; flows6 13000 200 "2001:db8:100:8000::"; endcaps "2001:db8:100:8000"
info "v6 more specific: A=$NA B=$NB C=$NC of $TOT"
[ "$NA" -eq 0 ] && [ "$NC" -eq 0 ] && [ "$NB" -ge 150 ] \
	&& pass "IPv6 longest prefix match: only the /49's announcer is eligible inside it" \
	|| fail "the v6 /48 leaked into the /49's answer (A=$NA B=$NB C=$NC)"

section "withdraw the more specific: the covering prefix's members take over"
birdcfg b 198.51.100.3 64502 100.100.0.0/16 2001:db8:100::/48   # B now announces the covering prefix instead
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" configure >/dev/null 2>&1
ok=""; for i in $(seq 1 40); do
	printf '%s' "$(xpl 100.100.200.5)" | grep -q "isp-a" && \
	  ! printf '%s' "$(xpl 100.100.200.5)" | grep -qi "isp-a.*no accepted BGP path" && { ok=1; break; }
	sleep 0.5
done
[ -n "$ok" ] && pass "with the /17 gone, the /16's members are eligible inside that range again" \
	|| { fail "the trie did not recover when the more specific prefix was withdrawn"; xpl 100.100.200.5 | sed 's/^/  /'; }
caps 5; flows 14000 200 "100.100.200."; endcaps "100.100.200"
info "after the withdrawal: A=$NA B=$NB C=$NC of $TOT"
[ "$NA" -ge 1 ] && [ "$NC" -ge 1 ] && pass "all three announcers now carry the destination" \
	|| fail "the covering prefix's members did not take over (A=$NA B=$NB C=$NC)"
[ "$TOT" -ge 170 ] && pass "no traffic was lost across the change ($TOT/200)" || fail "flows lost ($TOT/200)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
