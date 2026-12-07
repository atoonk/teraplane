#!/usr/bin/env bash
# 415 — BGP session failure at an internet exchange (docs/DESIGN-IBF.md, F2).
#
# This is the case Intent-Based Forwarding v1 could not express, and lab 411
# asserts the old behaviour deliberately: a member is judged by its LINK and its
# NEXT-HOP, so an upstream whose BGP session dropped kept taking new flows.
#
# At an IX that is exactly wrong. One Ethernet interface carries many peers, so
# the interface stays up and the ARP entry stays resolved when a single peer
# disappears — every local fact still says "healthy" while the path is gone.
# This lab builds a real shared L2 segment to make that unmistakable: three
# peers on one bridge, one router interface.
#
#   lan 10.0.0.10 ── e415l  teraplane  e415x ──┐
#                                          ├── (bridge: one IX segment) ── ISP A 198.51.100.2  AS 64501  weight 50
#                                          │                              ISP B 198.51.100.3  AS 64502  weight 30
#                                          └──                            ISP C 198.51.100.4  AS 64503  weight 20
#   all three announce 100.100.0.0/16
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e415
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology: one IX segment, three peers on it"
nsadd $T-l; nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
IMAC=$(cat /sys/class/net/${T}l/address)

# The exchange fabric: a bridge every participant hangs off, so all four
# addresses share one broadcast domain exactly as they would at a real IX.
ip link del $BR 2>/dev/null
ip link add $BR type bridge; ip link set $BR up
_LINK+=("$BR")
ixport() { # <root-if> <ns> <addr/len>
	vlink "$1" "$2" eth0
	ip link set "$1" master $BR
	innns "$2" ip addr add "$3" dev eth0
}
# The router's own port on the exchange.
vlink ${T}x $T-l ixrtr 2>/dev/null || true
ip link del ${T}x 2>/dev/null
ip link add ${T}x type veth peer name ${T}xb
ip link set ${T}x up; ip link set ${T}xb up; ip link set ${T}xb master $BR
ethtool -K ${T}x tx off rx off >/dev/null 2>&1
_LINK+=("${T}x")
ixport ${T}a $T-a 198.51.100.2/24
ixport ${T}b $T-b 198.51.100.3/24
ixport ${T}c $T-c 198.51.100.4/24

cat >"$RUNDIR/teraplane.conf" <<EOF
system {
    hostname $T;
    flows { enable; }
}
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; forwarding-policy egress; }
    ${T}x { driver afpacket; address 198.51.100.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { peer-as 64501; import all-in; }
        neighbor 198.51.100.3 { name transit-b; peer-as 64502; import all-in; }
        neighbor 198.51.100.4 { peer-as 64503; import all-in; }
    }
}
forwarding {
    group all-isps {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 50; }
        # Bound to its peer BY NAME. Identical in effect to writing the
        # address, and to what A and C get by inference — the point is that the
        # operator-facing form works and reads back the way it was written.
        member isp-b { next-hop 198.51.100.3; bgp-neighbor transit-b; weight 30; }
        member isp-c { next-hop 198.51.100.4; weight 20; }
    }
    policy egress { term rest { forward all-isps; } }
}
EOF

isp() { # <ns-suffix> <router-id> <as>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 100.100.0.0/16 blackhole; }
protocol bgp teraplane { local as $3; neighbor 198.51.100.1 as 65000;
                    ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
isp a 198.51.100.2 64501
isp b 198.51.100.3 64502
isp c 198.51.100.4 64503

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fwd() { rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
xpl() { rc "$SOCK" explain forwarding ${T}l 10.0.0.10 100.100.0.5 tcp 443 -sport "${1:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# elig_is <member> <all|partial|none> — the ELIGIBLE column. A shell FUNCTION,
# passed to expect_eventually directly: `bash -c` would spawn a shell where the
# rc/fwd helpers do not exist, and every poll would fail for that reason rather
# than the one under test.
elig_is() { fwd | grep -qE "$1.*[[:space:]]$2[[:space:]]"; }

section "all three sessions up, and all three eligible"
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && pass "three sessions established" \
	|| { fail "sessions not up"; bgp | sed 's/^/  /'; }
# PARTIAL, not "all": these peers announce one prefix and no default route, so
# no member holds a path to every destination. That is the honest aggregate —
# "all" would claim coverage of addresses none of them can reach.
for m in isp-a isp-b isp-c; do
	expect_eventually "$m is eligible for the prefixes its peer announces" 20 elig_is $m partial
done
expect_show "the provenance feed reports itself fresh" "$SOCK" "bgp-eligibility fresh" -- show forwarding
expect_show "an ordinary member's binding is inferred from its next-hop" "$SOCK" \
	"isp-a.*inferred" -- show forwarding
expect_show "a member bound by name reports the binding as explicit" "$SOCK" \
	"isp-b.*explicit" -- show forwarding
expect_show "and the peer is shown by the name the operator gave it" "$SOCK" \
	"isp-b.*transit-b \\(198\\.51\\.100\\.3\\)" -- show forwarding

# --- traffic ---------------------------------------------------------------
caps() {
	CA="$RUNDIR/a$1.pcap"; CB="$RUNDIR/b$1.pcap"; CC="$RUNDIR/c$1.pcap"
	ip netns exec $T-a tcpdump -ln -i eth0 -w "$CA" "ip and dst net 100.100.0.0/16" >/dev/null 2>&1 & QA=$!
	ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" "ip and dst net 100.100.0.0/16" >/dev/null 2>&1 & QB=$!
	ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" "ip and dst net 100.100.0.0/16" >/dev/null 2>&1 & QC=$!
	sleep 0.6
}
endcaps() {
	sleep 0.8; kill $QA $QB $QC 2>/dev/null; wait $QA $QB $QC 2>/dev/null
	# DISTINCT source ports: each is one flow, and counting packets would count
	# a retransmit as a second flow.
	f() { tcpdump -nr "$1" 2>/dev/null | grep -oE "10\.0\.0\.10\.[0-9]+" | sort -u | wc -l; }
	NA=$(f "$CA"); NB=$(f "$CB"); NC=$(f "$CC"); TOT=$((NA+NB+NC))
}
flows() { # <first-sport> <count>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='100.100.0.%d'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}
one() { # <sport>  — a single flow, repeatable
	innns $T-l python3 -c "
from scapy.all import *
sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='100.100.0.5')/TCP(sport=$1,dport=443,flags='S'),
      iface='eth0', verbose=0)" 2>/dev/null
}

section "traffic spreads 50/30/20 while everyone is eligible"
caps 1; flows 10000 200; endcaps
info "A=$NA B=$NB C=$NC of $TOT"
[ "$TOT" -ge 170 ] && pass "nearly every flow was forwarded ($TOT/200)" || fail "flows lost ($TOT/200)"
[ "$NA" -gt "$NB" ] && [ "$NB" -gt "$NC" ] && pass "the split follows the configured weights (A>B>C)" \
	|| fail "the split does not follow 50/30/20 (A=$NA B=$NB C=$NC)"

section "a flow pinned to ISP B, for the re-decide assertion below"
PINNED=""
for p in 30001 30002 30003 30004 30005 30006 30007 30008; do
	caps p$p; one $p; endcaps
	if [ "$NB" -ge 1 ]; then PINNED=$p; break; fi
done
[ -n "$PINNED" ] && pass "found a flow that pinned to ISP B (sport $PINNED)" \
	|| fail "no flow pinned to B; the re-decide assertion cannot run"

section "ISP B's BGP SESSION DROPS — the interface stays up and ARP stays resolved"
# `birdc disable`, not killing bird: killing it leaves the session up for the
# hold timer, which would measure BGP's timers rather than this feature.
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" disable teraplane >/dev/null 2>&1
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -le 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -le 2 ] && pass "the session count falls to two" \
	|| { fail "the session did not drop"; bgp | sed 's/^/  /'; }

# The whole point: every LOCAL fact about ISP B still says it is fine.
expect_show "the IX interface is still up and carrying the other two peers" "$SOCK" \
	"${T}x.*up" -- show interfaces
expect_show "ISP B's ARP entry is still resolved" "$SOCK" "198\.51\.100\.3.*reachable" -- show neighbors
expect_show "ISP B still reports healthy: nothing measured about it changed" "$SOCK" \
	"isp-b.*enabled.*healthy" -- show forwarding

section "...and ISP B is nevertheless ineligible, immediately"
expect_eventually "ISP B's aggregate eligibility falls to none" 20 elig_is isp-b none
expect_ok "ISP A is untouched" elig_is isp-a partial
expect_ok "ISP C is untouched" elig_is isp-c partial
out=$(xpl)
printf '%s' "$out" | grep -q "isp-b" && printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain gives ISP B's exact reason: no accepted path to this destination" \
	|| { fail "explain did not name the reason"; printf '%s\n' "$out" | sed 's/^/  /'; }

section "no new flows use ISP B, and traffic renormalises over A and C"
caps 2; flows 20000 200; endcaps
info "A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -eq 0 ] && pass "ISP B took NO new flows" || fail "ISP B took $NB new flows while ineligible"
[ "$TOT" -ge 170 ] && pass "no blackhole: the flows went somewhere ($TOT/200)" \
	|| fail "traffic was lost when the session dropped ($TOT/200)"
# 50 and 20 renormalise to 71% and 29%.
if [ "$TOT" -gt 0 ]; then
	SHARE=$((NA * 100 / TOT))
	info "ISP A took ${SHARE}% (50 of 50+20 = 71%)"
	[ "$SHARE" -ge 60 ] && [ "$SHARE" -le 82 ] && pass "the remaining weights renormalise (A ~71%)" \
		|| fail "A took ${SHARE}%, expected about 71%"
fi

section "the flow that was pinned to ISP B re-decides"
caps 3; one "$PINNED"; endcaps
info "the established flow now: A=$NA B=$NB C=$NC"
[ "$NB" -eq 0 ] && [ $((NA+NC)) -ge 1 ] \
	&& pass "the pinned flow moved off ISP B on its next packet" \
	|| fail "the pinned flow is still using an ineligible member (A=$NA B=$NB C=$NC)"
expect_show "the move is counted as a re-decision" "$SOCK" "flows re-decided: [1-9]" -- show forwarding

section "RECOVERY: the session comes back and so does ISP B"
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" enable teraplane >/dev/null 2>&1
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 3 ] && break; sleep 0.5; done
expect_eventually "ISP B is eligible again" 20 elig_is isp-b partial
caps 4; flows 40000 200; endcaps
info "A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -ge 1 ] && pass "ISP B takes new flows again" || fail "ISP B did not recover (B=$NB)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
