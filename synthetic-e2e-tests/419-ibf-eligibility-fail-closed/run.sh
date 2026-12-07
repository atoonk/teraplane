#!/usr/bin/env bash
# 419 — the eligibility gate is never bypassed (docs/DESIGN-IBF.md, F2).
#
# Every other eligibility lab starts from a healthy feed. This one starts from
# nothing at all, because the dangerous failure is the one where a router
# decides that not knowing means yes.
#
# Three cases, on the wire:
#
#   1. BEFORE THE FIRST SYNC. A group with bgp-eligibility has learned nothing.
#      With `fallback drop` its traffic is DROPPED — that is the operator's own
#      instruction applied consistently, and it is a real change from a router
#      that forwards the moment it boots. With `fallback fib` the same traffic
#      is routed normally. Both are asserted, because only having one of them
#      would let a bug in the gate look like the other.
#
#   2. A BINDING THAT MATCHES NOTHING. A member whose next-hop appears in no
#      accepted path is ineligible everywhere and its group falls back — it is
#      not silently excused. Its link is up and its next-hop is ARP-resolved
#      throughout, so nothing about its HEALTH explains it; the reason has to
#      come from the binding, and it has to say so.
#
#   3. AND THE FIX. `bgp-neighbor` binds that member to the peer whose routes
#      decide it, and the traffic starts flowing without anything else changing.
#      This is the route-server case: the address you forward to is not the
#      address the paths come from.
#
#   lan 10.0.0.10 ── e419l  teraplane  e419x ── (one IX segment) ── ISP A 198.51.100.2  AS 64501
#                                                              participant 198.51.100.5 (no BGP)
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit $E2E_SKIP; }
T=e419
SOCK="$RUNDIR/$T.sock"
BR=${T}br

section "Topology: one peer that is not running yet, and a participant with no BGP at all"
nsadd $T-l; nsadd $T-a; nsadd $T-d
vlink ${T}l $T-l eth0
innns $T-l ip addr add 10.0.0.10/24 dev eth0
innns $T-l ip route add default via 10.0.0.1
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
ixport ${T}d $T-d 198.51.100.5/24

# mkconf <rs-binding>  — the whole config, with the route-server member's
# binding as the one thing that changes.
mkconf() {
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; flows { enable; } }
interfaces {
    ${T}l { driver afpacket; address 10.0.0.1/24; forwarding-policy egress; }
    ${T}x { driver afpacket; address 198.51.100.1/24; }
}
routing {
    table main {
        # A route for the fallback-fib case only. The drop group's destination
        # has no route at all, so a packet that escaped the gate has nowhere to
        # go but the member — which is exactly what the assertion looks for.
        route 100.101.0.0/16 { next-hop 198.51.100.2; }
    }
    bgp {
        local-as 65000;
        router-id 10.0.0.1;
        filter all-in { permit 0.0.0.0/0 orlonger; }
        neighbor 198.51.100.2 { name transit-a; peer-as 64501; import all-in; }
    }
}
forwarding {
    group closed {
        bgp-eligibility;
        fallback drop;
        member isp-a { next-hop 198.51.100.2; }
    }
    group open {
        bgp-eligibility;
        fallback fib;
        member isp-a2 { next-hop 198.51.100.2; }
    }
    group rs {
        bgp-eligibility;
        fallback drop;
        # Forwards to a participant on the exchange; the paths come from the
        # route server. $1
        member isp-rs { next-hop 198.51.100.5; $1 }
    }
    policy egress {
        term closed { destination 100.100.0.0/16; forward closed; }
        term open   { destination 100.101.0.0/16; forward open; }
        term rs     { destination 100.102.0.0/16; forward rs; }
        term rest   { forward fib; }
    }
}
EOF
}
mkconf ""
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-l ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
# Resolve both next-hops so no assertion below can be explained by ARP.
innns $T-a ping -c1 -W1 198.51.100.1 >/dev/null 2>&1
innns $T-d ping -c1 -W1 198.51.100.1 >/dev/null 2>&1

fwd() { rc "$SOCK" show forwarding 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
xpl() { rc "$SOCK" explain forwarding ${T}l 10.0.0.10 "$1" tcp 443 -sport "${2:-40001}" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
elig_is() { fwd | grep -qE "$1[[:space:]].*[[:space:]]$2[[:space:]]"; }
member_active() { fwd | grep -qE "$1[[:space:]].*enabled.*healthy.*active"; }

caps() {
	CA="$RUNDIR/a$1.pcap"; CD="$RUNDIR/d$1.pcap"
	ip netns exec $T-a tcpdump -ln -i eth0 -w "$CA" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QA=$!
	ip netns exec $T-d tcpdump -ln -i eth0 -w "$CD" "ip and dst net 100.96.0.0/11" >/dev/null 2>&1 & QD=$!
	sleep 0.6
}
endcaps() { # <dst-pattern>
	sleep 0.8; kill $QA $QD 2>/dev/null; wait $QA $QD 2>/dev/null
	f() { tcpdump -nr "$1" 2>/dev/null | grep "$2" | grep -oE "10\.0\.0\.10\.[0-9]+" | sort -u | wc -l; }
	NA=$(f "$CA" "$1"); ND=$(f "$CD" "$1"); TOT=$((NA+ND))
}
flows() { # <first-sport> <count> <dst-prefix>
	innns $T-l python3 -c "
from scapy.all import *
pkts=[Ether(dst='$IMAC')/IP(src='10.0.0.10',dst='$3%d'%(1+(i%250)))/TCP(sport=$1+i,dport=443,flags='S') for i in range($2)]
sendp(pkts, iface='eth0', inter=0.004, verbose=0)" 2>/dev/null
}
drops_of() { # <group>
	rc "$SOCK" show forwarding "$1" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' |
		grep -oE "drops [0-9]+" | head -1 | awk '{print $2}'
}

section "(1) BEFORE THE FIRST SYNC: nothing has been learned"
expect_show "the member's link and next-hop are fine — this is not a health problem" "$SOCK" \
	"isp-a.*enabled.*healthy.*active" -- show forwarding
expect_ok "and it is nevertheless eligible for nothing" elig_is isp-a none
out=$(xpl 100.100.0.5)
# The alternation deliberately does NOT include "no accepted BGP path": that is
# the string this assertion exists to rule OUT. Accepting it made the check pass
# for the very answer it was written to catch, which is how the box came to
# report "your peer does not carry this destination" during every boot.
printf '%s' "$out" | grep -qiE "no eligibility data|NO DATA YET" \
	&& pass "explain says why: there is no eligibility data for this table yet" \
	|| { fail "explain did not distinguish 'nothing learned' from 'no path'"; printf '%s\n' "$out" | sed 's/^/  /'; }
printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& { fail "explain blamed the peer for having no path when nothing has been learned"; printf '%s\n' "$out" | sed 's/^/  /'; } \
	|| pass "and it does not blame the peer for a path it was never asked about"

section "(1a) fallback drop: the traffic is dropped rather than sent to a member"
D0=$(drops_of closed)
caps 1; flows 10000 120 "100.100.0."; endcaps "100.100"
info "with no eligibility data: A=$NA D=$ND of $TOT"
[ "$TOT" -eq 0 ] && pass "not one packet reached a member: the gate was not bypassed" \
	|| fail "$TOT flows were forwarded by a group that knows nothing"
D1=$(drops_of closed)
info "drops $D0 -> $D1"
[ "${D1:-0}" -gt "${D0:-0}" ] && pass "and they are counted as drops, not lost silently" \
	|| fail "the drops were not counted (${D0:-0} -> ${D1:-0})"

section "(1b) fallback fib: the same situation, routed normally"
caps 2; flows 11000 120 "100.101.0."; endcaps "100.101"
info "fallback fib: A=$NA D=$ND of $TOT"
[ "$NA" -ge 100 ] && pass "the traffic took the ordinary route ($NA/120)" \
	|| fail "fallback fib did not forward ($NA/120)"
expect_show "and the fallback is counted" "$SOCK" "fallbacks [1-9]" -- show forwarding open

section "(2) the peer comes up: the gate opens for the members it covers"
cat >"$RUNDIR/bird-a.conf" <<EOF
router id 198.51.100.2;
protocol device { }
protocol static { ipv4;
    route 100.100.0.0/16 blackhole;
    route 100.101.0.0/16 blackhole;
    route 100.102.0.0/16 blackhole;
}
protocol bgp teraplane { local as 64501; neighbor 198.51.100.1 as 65000;
                    ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 1 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 1 ] && pass "the session came up" || { fail "no session"; bgp | sed 's/^/  /'; }
expect_eventually "ISP A becomes eligible for what the peer announces" 30 elig_is isp-a partial
caps 3; flows 12000 120 "100.100.0."; endcaps "100.100"
info "after the first sync: A=$NA D=$ND of $TOT"
[ "$NA" -ge 100 ] && pass "the traffic the router was dropping now leaves by ISP A ($NA/120)" \
	|| fail "the gate did not open ($NA/120)"

section "(3) a binding that matches nothing is enforced, not excused"
# isp-rs forwards to a participant that runs no BGP. Its link is up and its
# next-hop is resolved: nothing about its health says a word about this.
expect_ok "the route-server member is up and healthy" member_active isp-rs
expect_ok "and eligible for nothing at all" elig_is isp-rs none
expect_show "the reason names the binding, not the member's health" "$SOCK" \
	"isp-rs.*binding matches no accepted path" -- show forwarding
out=$(xpl 100.102.0.5)
printf '%s' "$out" | grep -qi "no accepted BGP path" \
	&& pass "explain gives the per-destination answer for it too" \
	|| { fail "explain did not report the binding"; printf '%s\n' "$out" | sed 's/^/  /'; }
D0=$(drops_of rs)
caps 4; flows 13000 120 "100.102.0."; endcaps "100.102"
info "unbound-in-practice member: A=$NA D=$ND of $TOT"
[ "$TOT" -eq 0 ] && pass "its group dropped the traffic rather than presume the member could carry it" \
	|| fail "$TOT flows went to a member whose binding has never matched anything"
D1=$(drops_of rs)
[ "${D1:-0}" -gt "${D0:-0}" ] && pass "counted as drops" || fail "not counted (${D0:-0} -> ${D1:-0})"

section "(3a) THE FIX: bind it to the peer whose routes decide it"
mkconf "bgp-neighbor transit-a;"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit 2>&1) || info "commit said: $out"
expect_eventually "the member is eligible as soon as it is bound to the right peer" 30 elig_is isp-rs partial
expect_show "and the binding now reads as explicit" "$SOCK" "isp-rs.*explicit" -- show forwarding
expect_show "naming the peer the operator named" "$SOCK" \
	"isp-rs.*transit-a \\(198\\.51\\.100\\.2\\)" -- show forwarding
caps 5; flows 14000 120 "100.102.0."; endcaps "100.102"
info "after binding: A=$NA D=$ND of $TOT"
[ "$ND" -ge 100 ] && pass "the traffic now leaves by the participant it was configured to use ($ND/120)" \
	|| fail "the explicit binding did not open the gate (D=$ND)"
# The distinction the two columns exist for: eligibility came from transit-a's
# routes, and the packets went to 198.51.100.5. Different questions, both true.
[ "$NA" -eq 0 ] && pass "and not to the peer whose routes made it eligible: VIA and BGP-PEER are different things" \
	|| fail "traffic went to the BGP peer instead of the configured next-hop (A=$NA)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
