#!/usr/bin/env bash
# 527 - A following virtual router and BGP: the subnet it brings is announced
# by the Active Router and by nobody else.
#
#               upstream (BIRD, AS 65010) 192.0.2.10, 2001:db8:1::10
#                   |           its only routes to the inside LAN are BGP
#            ---------------- uplink LAN: VRID 10
#             |            |
#            r1 .2        r2 .3      AS 65001, `redistribute connected`
#             |            |
#            ---------------- inside LAN: no router has an address of its own
#                   |          gateway 198.51.100.1/24 and 2001:db8:2::1/64
#                 host 198.51.100.10, 2001:db8:2::10
#
# The inside subnet is a connected route only on the router whose follower is
# Active, so `redistribute connected` announces it from there alone.
#
#   - the upstream learns both subnets from r1 (Active) and not from r2, and
#     reaches the host that way; on the wire r2 never sends an UPDATE with
#     the prefix while it is Backup;
#   - r1 stops: the upstream's route moves to r2; r1 comes back and preempts:
#     r2 withdraws, the route moves back;
#   - with a session between the two routers, the Backup has a BGP route to
#     the inside LAN through the Active and can reach the host; when it takes
#     over the connected route replaces it, and when it stands down the BGP
#     route returns. (The Backup then passes the route on to the upstream
#     too, as BGP has it: the upstream holds two paths and uses r1's own.)
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird is not installed"; exit $E2E_SKIP; }
T=e527
S1="$RUNDIR/$T-1.sock" S2="$RUNDIR/$T-2.sock"
U=$T-u
UP4=192.0.2.1 UP6=2001:db8:1::1
VIP4=198.51.100.1 VIP6=2001:db8:2::1
H4=198.51.100.10 H6=2001:db8:2::10

section "Topology"
vrswitch $T-sw lan0 lan1
for r in a b; do
	vrport ${T}${r}0 $T-sw ${r}0 lan0
	vrport ${T}${r}1 $T-sw ${r}1 lan1
done
vrhost $U $T-sw u0 lan0 192.0.2.10/24 $UP4 2001:db8:1::10/64 $UP6
vrhost $T-h $T-sw h0 lan1 $H4/24 $VIP4 $H6/64 $VIP6
# the upstream has no default route: BGP is its only way to the inside LAN
ip -n $U route del default; ip -n $U -6 route del default

conf() { # <file> <a|b> <host octet> <priority> <ibgp: yes|no>
	local other=$(( $3 == 2 ? 3 : 2 )) ibgp=""
	[ "$5" = yes ] && ibgp="
        neighbor 192.0.2.$other { peer-as 65001; import inside; export inside; }
        neighbor 2001:db8:1::$other { peer-as 65001; import inside; export inside; }"
	cat >"$1" <<CONF
system {
    hostname r$(( $3 - 1 ));
}
interfaces {
    ${T}${2}0 {
        driver afpacket;
        address 192.0.2.$3/24;
        address 2001:db8:1::$3/64;
        vrrp 10 { address $UP4; address $UP6; priority $4; }
    }
    ${T}${2}1 {
        driver afpacket;
        vrrp 20 { address $VIP4/24; address $VIP6/64; follow ${T}${2}0 vrrp 10; }
    }
}
routing {
    table main {
    }
    bgp {
        local-as 65001;
        router-id 192.0.2.$3;
        redistribute connected;
        filter inside { permit 198.51.100.0/24; permit 2001:db8:2::/64; }
        neighbor 192.0.2.10 { peer-as 65010; export inside; }
        neighbor 2001:db8:1::10 { peer-as 65010; export inside; }$ibgp
    }
}
CONF
}
conf "$RUNDIR/r1.conf" a 2 200 no
conf "$RUNDIR/r2.conf" b 3 100 no
conf "$RUNDIR/r1.ibgp.conf" a 2 200 yes
conf "$RUNDIR/r2.ibgp.conf" b 3 100 yes
cat >"$RUNDIR/bird.conf" <<CONF
router id 192.0.2.10;
protocol device { }
protocol kernel k4 { ipv4 { import none; export all; }; }
protocol kernel k6 { ipv6 { import none; export all; }; }
template bgp R { local as 65010; connect retry time 2; connect delay time 1; error wait time 2, 4; }
protocol bgp r1v4 from R { neighbor 192.0.2.2 as 65001; ipv4 { import all; export none; }; }
protocol bgp r2v4 from R { neighbor 192.0.2.3 as 65001; ipv4 { import all; export none; }; }
protocol bgp r1v6 from R { local 2001:db8:1::10 as 65010; neighbor 2001:db8:1::2 as 65001; ipv6 { import all; export none; }; }
protocol bgp r2v6 from R { local 2001:db8:1::10 as 65010; neighbor 2001:db8:1::3 as 65001; ipv6 { import all; export none; }; }
CONF
BIRDC() { innns $U birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
# from <prefix> : the BGP protocols the upstream holds the prefix from
from() { BIRDC show route "$1" all | grep -oE "\[r[12]v[46] " | tr -d '[ ' | sort | tr '\n' ' ' | sed 's/ $//'; }
via4() { ip -n $U route get $H4 2>/dev/null | grep -oE "via [0-9.]+" | head -1; }
via6() { ip -n $U -6 route get $H6 2>/dev/null | grep -oE "via [0-9a-f:]+" | head -1; }
learned() { [ "$(from 198.51.100.0/24)" = "$1v4" ] && [ "$(from 2001:db8:2::/64)" = "$1v6" ]; }
up() { [ "$(BIRDC show protocols | grep -cE "^r[12]v[46] .* Established")" = "$1" ]; }
all() { # <socket> <a|b> <state>
	vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3" &&
		vr_is "$1" ${T}${2}1 20 ipv4 state "$3" && vr_is "$1" ${T}${2}1 20 ipv6 state "$3"
}
routes() { rc "$1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rt() { routes "$1" | grep -E "^$2 " | awk '{print $2}' | sort -u | tr '\n' ' ' | sed 's/ $//'; } # sources of a prefix
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
between() {
	[ "$2" -ge "$3" ] && [ "$2" -le "$4" ] && pass "$1: $2 (want $3 to $4)" || fail "$1: $2, want $3 to $4"
}
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
reach() {
	expect_ping "$1: host -> upstream" $T-h 192.0.2.10
	expect_ping6 "$1: host -> upstream, IPv6" $T-h 2001:db8:1::10
	expect_ping "$1: upstream -> host" $U $H4
	expect_ping6 "$1: upstream -> host, IPv6" $U $H6
}
watch() { pingloss $T-h 192.0.2.10 "$1" "$RUNDIR/ping4.$2"; pingloss $T-h 2001:db8:1::10 "$1" "$RUNDIR/ping6.$2"; W=$2; }
loss() {
	lost_pings "$RUNDIR/ping4.$W"; between "$1, pings lost of one every 20 ms" "$LOST" "$2" "$3"
	lost_pings "$RUNDIR/ping6.$W"; between "and over IPv6" "$LOST" "$2" "$3"
}
# updates <pcap> : the prefixes a router announced or withdrew, one per line
updates() { tcpdump -n -v -r "$1" 'tcp port 179' 2>/dev/null | grep -E "198\.51\.100\.0/24|2001:db8:2::/64|Withdrawn|Update Message"; }

capture $T-sw b0 "-Q in tcp port 179" "$RUNDIR/b0-bgp.pcap"; CAPB=$_CAP_PID
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
P2=$LASTPID
innns $U bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

section "the subnet is announced by the Active Router alone"
wait_for 10 all "$S1" a active && pass "r1 is Active on both LANs" || fail "r1: $(rc "$S1" show vrrp | head -6)"
all "$S2" b backup && pass "r2 is Backup on both" || fail "r2: $(rc "$S2" show vrrp | head -6)"
wait_for 30 up 4 && pass "the upstream has its four sessions" || { fail "sessions"; BIRDC show protocols; tail "$RUNDIR/bird.log"; }
wait_for 10 learned r1 && pass "the upstream holds both subnets from r1 and only from r1" || { fail "the upstream holds [$(from 198.51.100.0/24)] and [$(from 2001:db8:2::/64)]"; BIRDC show route; }
is "its route to the host is r1's own address" "$(via4)" "via 192.0.2.2"
via6 | grep -qE "via (2001:db8:1::2|fe80::)" && pass "and over IPv6 ($(via6))" || fail "IPv6 route is [$(via6)]"
is "r2 has no route to the inside LAN" "$(rt "$S2" 198.51.100.0/24)$(rt "$S2" 2001:db8:2::/64)" ""
reach "r1 Active"
sleep 2
learned r1 && pass "two seconds on: still from r1 alone" || fail "moved: [$(from 198.51.100.0/24)] [$(from 2001:db8:2::/64)]"

section "r1 stops: the route moves to r2"
watch 5 fail
sleep 1
T0=$(date +%s%N)
kill -TERM "$P1"
wait_for 5 learned r2
between "the upstream holds both subnets from r2, milliseconds after the signal" "$(ms_since "$T0")" 300 2500
all "$S2" b active && pass "r2 is Active on both LANs" || fail "r2: $(rc "$S2" show vrrp | head -6)"
is "the upstream's route to the host is r2" "$(via4)" "via 192.0.2.3"
is "r2 has the subnets as connected routes" "$(rt "$S2" 198.51.100.0/24) $(rt "$S2" 2001:db8:2::/64)" "connected connected"
loss "over the failover" 15 120
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null"
reach "r2 Active"

section "r1 comes back and preempts: r2 withdraws, the route moves back"
watch 12 back
rm -f "$S1"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
wait_for 10 all "$S1" a active && pass "r1 is Active on both LANs" || fail "r1: $(rc "$S1" show vrrp | head -6)"
wait_for 3 all "$S2" b backup && pass "r2 is Backup on both" || fail "r2: $(rc "$S2" show vrrp | head -6)"
wait_for 15 learned r1 && pass "the upstream holds both subnets from r1 alone again" || { fail "the upstream holds [$(from 198.51.100.0/24)] and [$(from 2001:db8:2::/64)]"; BIRDC show protocols; }
is "r2 has no route to the inside LAN" "$(rt "$S2" 198.51.100.0/24)$(rt "$S2" 2001:db8:2::/64)" ""
sleep 3
lost_pings "$RUNDIR/ping4.back"; info "pings lost over the return, of one every 20 ms: $LOST (IPv4)"; L4=$LOST
lost_pings "$RUNDIR/ping6.back"; info "and $LOST (IPv6)"
between "the return costs no more than the time r1's sessions take" "$L4" 0 150
reach "r1 Active again"

section "on the wire: what r2 told the upstream"
kill $CAPB 2>/dev/null; wait $CAPB 2>/dev/null
tcpdump -n -v -r "$RUNDIR/b0-bgp.pcap" 'dst host 192.0.2.10 or dst host 2001:db8:1::10' 2>/dev/null >"$RUNDIR/b0-bgp.txt"
info "r2's UPDATE messages to the upstream:"; grep -E "Update Message|198\.51\.100\.0/24|2001:db8:2::/64|Withdrawn|End-of-Rib|MP_UNREACH|MP_REACH" "$RUNDIR/b0-bgp.txt" | sed -E 's/^ +//' | uniq -c | sed 's/^/      /' | head -30
n4=$(grep -c "198\.51\.100\.0/24" "$RUNDIR/b0-bgp.txt"); n6=$(grep -c "2001:db8:2::/64" "$RUNDIR/b0-bgp.txt")
is "r2 named 198.51.100.0/24 twice: one announcement, one withdrawal" "$n4" 2
is "and 2001:db8:2::/64 twice" "$n6" 2
is "one of the two is the withdrawal" "$(grep -A1 "Withdrawn routes:" "$RUNDIR/b0-bgp.txt" | grep -c "198\.51\.100\.0/24")" 1
is "and for IPv6, one in a reach and one in an unreach attribute" "$(grep -A3 "Multi-Protocol Reach NLRI" "$RUNDIR/b0-bgp.txt" | grep -c "2001:db8:2::/64") $(grep -A3 "Multi-Protocol Unreach NLRI" "$RUNDIR/b0-bgp.txt" | grep -c "2001:db8:2::/64")" "1 1"

section "with a session between the routers the Backup has a route through the Active"
for r in 1 2; do
	s=S$r
	expect_ok "r$r: config load" rc "${!s}" config load "$RUNDIR/r$r.ibgp.conf"
	expect_ok "r$r: commit" rc "${!s}" commit -comment ibgp
done
bgp_route() { [ "$(rt "$1" 198.51.100.0/24)" = bgp-ibgp ] && [ "$(rt "$1" 2001:db8:2::/64)" = bgp-ibgp ]; }
wait_for 30 bgp_route "$S2" && pass "r2 has both subnets by BGP" || { fail "r2's routes: [$(rt "$S2" 198.51.100.0/24)] [$(rt "$S2" 2001:db8:2::/64)]"; rc "$S2" show bgp; }
routes "$S2" | grep -E "^198\.51\.100\.0/24 " | grep -q "192\.0\.2\.2" && pass "through r1's address" || { fail "next hop"; routes "$S2" | sed 's/^/      /'; }
all "$S1" a active && all "$S2" b backup && pass "the commit moved no virtual router" || fail "moved: $(rc "$S1" show vrrp | head -6)"
is "r1 still has them as connected routes, and best" "$(routes "$S1" | grep -E "^198\.51\.100\.0/24 +connected .* active" | wc -l)" 1
rc "$S2" ping $H4 -count 3 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "3 received" && pass "r2, the Backup, reaches the host" || { fail "r2 cannot reach the host"; rc "$S2" ping $H4 -count 3 2>&1 | tail -3; }
reach "with the session"
twopaths() { [ "$(from 198.51.100.0/24)" = "r1v4 r2v4" ]; }
wait_for 10 twopaths
is "the upstream now holds two paths, r1's own and the one r2 passes on" "$(from 198.51.100.0/24)" "r1v4 r2v4"
is "and still sends to r1" "$(via4)" "via 192.0.2.2"

section "the Backup takes over: its connected route replaces the BGP one"
watch 5 fail2
sleep 1
kill -TERM "$P1"
wait_for 5 all "$S2" b active && pass "r2 is Active on both LANs" || fail "r2: $(rc "$S2" show vrrp | head -6)"
wait_for 5 learned r2 && pass "the upstream holds both subnets from r2" || fail "the upstream holds [$(from 198.51.100.0/24)] and [$(from 2001:db8:2::/64)]"
is "r2's best route is the connected one" "$(routes "$S2" | grep -E "^198\.51\.100\.0/24 +connected .* active" | wc -l)" 1
loss "over the failover" 15 120
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null"
reach "r2 Active, r1 gone"
rm -f "$S1"
start_teraplane "$RUNDIR/r1.ibgp.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
P1=$LASTPID
wait_for 10 all "$S1" a active && pass "r1 is back and Active" || fail "r1: $(rc "$S1" show vrrp | head -6)"
wait_for 30 bgp_route "$S2" && pass "r2 stood down: its connected routes are gone and the BGP ones are back" || { fail "r2's routes: [$(rt "$S2" 198.51.100.0/24)] [$(rt "$S2" 2001:db8:2::/64)]"; routes "$S2" | sed 's/^/      /'; }
reach "r1 Active, at the end"
for s in "$S1" "$S2"; do
	rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
done
grep -l "command not found" "$RUNDIR"/*.log 2>/dev/null | head -1 | grep -q . && fail "a command of the lab was not found" || pass "every command of the lab ran"

finish
