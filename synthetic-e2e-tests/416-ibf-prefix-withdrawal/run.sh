#!/usr/bin/env bash
# 416 — one peer withdraws ONE prefix (docs/DESIGN-IBF.md, F2).
#
# Lab 415 covers the coarse case: a session drops and the member is out
# everywhere. This is the fine one, and it is the reason eligibility is answered
# per destination rather than per member. All three sessions stay ESTABLISHED
# throughout. ISP B simply stops advertising one of the two prefixes.
#
# It must go ineligible for THAT destination and stay eligible for the other, on
# the wire, for both new flows and flows already running.
#
#   lan 10.0.0.10 ── e416l  teraplane  e416x ── (one IX segment) ── ISP A 198.51.100.2  AS 64501  weight 50
#                                                              ISP B 198.51.100.3  AS 64502  weight 30
#                                                              ISP C 198.51.100.4  AS 64503  weight 20
#   all three announce 100.100.0.0/16 (kept) and 100.101.0.0/16 (B withdraws it)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e416
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology: one IX segment, three peers, two prefixes each"
nsadd $T-l; nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0; innns $T-l ip route add default via 10.0.0.1
IMAC=$(cat /sys/class/net/${T}l/address)

ip link del $BR 2>/dev/null
ip link add $BR type bridge; ip link set $BR up
_LINK+=("$BR")
ixport() { vlink "$1" "$2" eth0; ip link set "$1" master $BR; innns "$2" ip addr add "$3" dev eth0; }
ip link del ${T}x 2>/dev/null
ip link add ${T}x type veth peer name ${T}xb
ip link set ${T}x up; ip link set ${T}xb up; ip link set ${T}xb master $BR
ethtool -K ${T}x tx off rx off >/dev/null 2>&1
_LINK+=("${T}x")
ixport ${T}a $T-a 198.51.100.2/24
ixport ${T}b $T-b 198.51.100.3/24
ixport ${T}c $T-c 198.51.100.4/24

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; flows { enable; } }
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
        neighbor 198.51.100.3 { peer-as 64502; import all-in; }
        neighbor 198.51.100.4 { peer-as 64503; import all-in; }
    }
}
forwarding {
    group all-isps {
        bgp-eligibility;
        member isp-a { next-hop 198.51.100.2; weight 50; }
        member isp-b { next-hop 198.51.100.3; weight 30; }
        member isp-c { next-hop 198.51.100.4; weight 20; }
    }
    policy egress { term rest { forward all-isps; } }
}
EOF

# birdcfg <suffix> <router-id> <as> <extra-static-routes>
birdcfg() {
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static {
    ipv4;
    route 100.100.0.0/16 blackhole;
$4
}
protocol bgp teraplane { local as $3; neighbor 198.51.100.1 as 65000;
                    ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
BOTH='    route 100.101.0.0/16 blackhole;'
birdcfg a 198.51.100.2 64501 "$BOTH"
birdcfg b 198.51.100.3 64502 "$BOTH"
birdcfg c 198.51.100.4 64503 "$BOTH"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
for p in a b c; do
	innns "$T-$p" bird -f -c "$RUNDIR/bird-$p.conf" -s "$RUNDIR/bird-$p.ctl" >"$RUNDIR/bird-$p.log" 2>&1 & _PIDS+=($!)
done

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
fwd() { rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# xpl <second-octet> [sport] — explain for a destination in 100.<oct>.0.0/16
xpl() { rc "$SOCK" explain forwarding ${T}l 10.0.0.10 100.$1.0.5 tcp 443 -sport "${2:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
sessions() { bgp | grep -cE 'ESTABLISHED'; }

section "all three sessions up, both prefixes learned from all three"
for i in $(seq 1 80); do [ "$(sessions)" -ge 3 ] && break; sleep 0.5; done
[ "$(sessions)" -ge 3 ] && pass "three sessions established" || { fail "sessions not up"; bgp | sed 's/^/  /'; }
expect_show "the shared prefix is installed" "$SOCK" "100\.100\.0\.0/16" -- show routes
expect_show "the second prefix is installed" "$SOCK" "100\.101\.0\.0/16" -- show routes

caps() {
	CA="$RUNDIR/a$1.pcap"; CB="$RUNDIR/b$1.pcap"; CC="$RUNDIR/c$1.pcap"
	ip netns exec $T-a tcpdump -ln -i eth0 -w "$CA" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QA=$!
	ip netns exec $T-b tcpdump -ln -i eth0 -w "$CB" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QB=$!
	ip netns exec $T-c tcpdump -ln -i eth0 -w "$CC" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QC=$!
	sleep 0.6
}
endcaps() { # <dst-pattern>
	sleep 0.8; kill $QA $QB $QC 2>/dev/null; wait $QA $QB $QC 2>/dev/null
	f() { tcpdump -nr "$1" 2>/dev/null | grep "$2" | grep -oE "10\.0\.0\.10\.[0-9]+" | sort -u | wc -l; }
	NA=$(f "$CA" "$1"); NB=$(f "$CB" "$1"); NC=$(f "$CC" "$1"); TOT=$((NA+NB+NC))
}
flows() { # <first-sport> <count> <second-octet>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='100.$3.0.%d'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}
one() { # <sport> <second-octet>
	innns $T-l python3 -c "
from scapy.all import *
sendp(Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='100.$2.0.5')/TCP(sport=$1,dport=443,flags='S'),
      iface='eth0', verbose=0)" 2>/dev/null
}

section "before the withdrawal, ISP B carries both prefixes"
caps 1; flows 10000 150 100; endcaps "100\.100\."
info "to 100.100.x: A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -ge 1 ] && pass "ISP B takes flows to 100.100.0.0/16" || fail "ISP B took none (B=$NB)"
caps 2; flows 11000 150 101; endcaps "100\.101\."
info "to 100.101.x: A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -ge 1 ] && pass "ISP B takes flows to 100.101.0.0/16" || fail "ISP B took none (B=$NB)"

section "pin one flow to ISP B for EACH prefix"
PIN101=""; PIN100=""
for p in 31001 31002 31003 31004 31005 31006 31007 31008; do
	caps p; one $p 101; endcaps "100\.101\."
	if [ "$NB" -ge 1 ]; then PIN101=$p; break; fi
done
for p in 32001 32002 32003 32004 32005 32006 32007 32008; do
	caps q; one $p 100; endcaps "100\.100\."
	if [ "$NB" -ge 1 ]; then PIN100=$p; break; fi
done
[ -n "$PIN101" ] && pass "a flow to 100.101.x is pinned to ISP B (sport $PIN101)" \
	|| fail "no flow to 100.101.x pinned to B"
[ -n "$PIN100" ] && pass "a flow to 100.100.x is pinned to ISP B (sport $PIN100)" \
	|| fail "no flow to 100.100.x pinned to B"

section "ISP B WITHDRAWS 100.101.0.0/16 — its session stays up"
birdcfg b 198.51.100.3 64502 ""     # drop the second prefix, keep the first
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" configure >/dev/null 2>&1
sleep 2
[ "$(sessions)" -ge 3 ] && pass "all three sessions are still ESTABLISHED" \
	|| { fail "a session dropped; this lab is about a withdrawal, not a session"; bgp | sed 's/^/  /'; }
expect_show "ISP B still reports healthy" "$SOCK" "isp-b.*enabled.*healthy" -- show forwarding
# PARTIAL, not none: it still carries the other prefix. The aggregate column
# cannot say more than that, which is exactly why it does not try to answer a
# destination-specific question -- explain does that, below.
elig_is() { fwd | grep -qE "$1.*[[:space:]]$2[[:space:]]"; }
expect_eventually "ISP B's aggregate eligibility stays partial, not none" 20 elig_is isp-b partial

section "explain answers per destination, and the two answers differ"
out=$(xpl 101)
printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain: ISP B has no path to 100.101.0.5" \
	|| { fail "explain did not report the withdrawal"; printf '%s\n' "$out" | sed 's/^/  /'; }
out=$(xpl 100)
printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& { fail "explain wrongly reports ISP B ineligible for 100.100.0.5"; printf '%s\n' "$out" | sed 's/^/  /'; } \
	|| pass "explain: ISP B still has a path to 100.100.0.5"

section "NEW flows: B is skipped for the withdrawn prefix only"
caps 3; flows 20000 150 101; endcaps "100\.101\."
info "to the withdrawn 100.101.x: A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -eq 0 ] && pass "ISP B takes NO new flows to the withdrawn prefix" \
	|| fail "ISP B took $NB new flows to a prefix it withdrew"
[ "$TOT" -ge 120 ] && pass "no blackhole: A and C carry them ($TOT/150)" || fail "flows lost ($TOT/150)"
caps 4; flows 21000 150 100; endcaps "100\.100\."
info "to the still-advertised 100.100.x: A=$NA B=$NB C=$NC of $TOT"
[ "$NB" -ge 1 ] && pass "ISP B still takes new flows to the prefix it kept" \
	|| fail "ISP B lost traffic it should still carry (B=$NB)"

section "PINNED flows: only the affected one moves"
caps 5; one "$PIN101" 101; endcaps "100\.101\."
info "the pinned 100.101.x flow: A=$NA B=$NB C=$NC"
[ "$NB" -eq 0 ] && [ $((NA+NC)) -ge 1 ] \
	&& pass "the flow to the withdrawn prefix re-decided off ISP B" \
	|| fail "a pinned flow is still using a member with no path to its destination"
caps 6; one "$PIN100" 100; endcaps "100\.100\."
info "the pinned 100.100.x flow: A=$NA B=$NB C=$NC"
[ "$NB" -ge 1 ] && pass "the unrelated flow on ISP B did not move" \
	|| fail "an unrelated flow was disturbed by a withdrawal that did not affect it (B=$NB)"

section "RESTORE: B advertises it again and takes new flows for it"
birdcfg b 198.51.100.3 64502 "$BOTH"
innns $T-b birdc -s "$RUNDIR/bird-b.ctl" configure >/dev/null 2>&1
sleep 2
had=0
for i in $(seq 1 12); do
	caps 7; flows $((50000 + i * 200)) 150 101; endcaps "100\.101\."
	if [ "$NB" -ge 1 ]; then had=1; break; fi
	sleep 1
done
info "after restore, to 100.101.x: A=$NA B=$NB C=$NC of $TOT"
[ "$had" -eq 1 ] && pass "ISP B takes new flows to the restored prefix" \
	|| fail "ISP B did not recover for the restored prefix (B=$NB)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
