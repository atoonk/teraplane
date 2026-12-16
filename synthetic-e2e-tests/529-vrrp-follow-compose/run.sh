#!/usr/bin/env bash
# 529 - A following virtual router beside the rest of the configuration: unit 0
# of the IRB, a commit that fails half way, static routes, and an address that
# becomes the gateway.
#
#               upstream (BIRD, AS 65010) 192.0.2.10, 2001:db8:1::10
#                   |
#            ---------------- uplink LAN: VRID 10
#             |            |
#            r1 .2        r2 .3      AS 65001, redistribute connected + static
#             |            |
#            bd1 (irb.0)  bd1 (irb.0)   the follower is on unit 0 of the IRB
#             |            |
#            ---------------- inside LAN, gateway 198.51.100.1/24, 2001:db8:2::1/64
#                   |
#                 host 198.51.100.10: also the next hop of 203.0.113.0/24
#
#   - irb.0 works as a follower like any other unit: the subnet is in the RIB
#     and announced by the Active Router alone;
#   - a static route through the brought subnet is announced by the Active
#     Router alone, although both routers have it configured;
#   - a commit that binds a spare port to a bridge domain and then fails leaves
#     every virtual router, the routes and the announcements as they were;
#   - the gateway address moves from the follower to an address of the
#     interface's own and back, each in one commit, and stays reachable.
source "$(dirname "$0")/../lib/common.sh"
source "$(dirname "$0")/../lib/vrrp.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird is not installed"; exit $E2E_SKIP; }
T=e529
S1="$RUNDIR/$T-1.sock" S2="$RUNDIR/$T-2.sock"
U=$T-u
UP4=192.0.2.1 UP6=2001:db8:1::1
VIP4=198.51.100.1 VIP6=2001:db8:2::1
H4=198.51.100.10 H6=2001:db8:2::10

section "Topology"
vrswitch $T-sw lan0 lan1 spare
for r in a b; do
	vrport ${T}${r}0 $T-sw ${r}0 lan0
	vrport ${T}${r}1 $T-sw ${r}1 lan1
done
vrport ${T}a2 $T-sw a2 spare
vrhost $U $T-sw u0 lan0 192.0.2.10/24 $UP4 2001:db8:1::10/64 $UP6
vrhost $T-h $T-sw h0 lan1 $H4/24 $VIP4 $H6/64 $VIP6
ip -n $U route del default; ip -n $U -6 route del default
ip -n $T-h addr add 203.0.113.1/24 dev lo

conf() { # <file> <a|b> <host octet> <priority> <irb body> <extra interface text> <extra top-level text>
	cat >"$1" <<CONF
system {
    hostname r$(( $3 - 1 ));
    $7
}
interfaces {
    ${T}${2}0 {
        driver afpacket;
        address 192.0.2.$3/24;
        address 2001:db8:1::$3/64;
        vrrp 10 { address $UP4; address $UP6; priority $4; }
    }
    ${T}${2}1 { driver afpacket; bridge-domain bd1; }
    $6
    irb {
        unit 0 { $5 }
    }
}
bridge-domains {
    bd1 { l3-interface irb.0; }
    extra { }
}
routing {
    table main {
        route 203.0.113.0/24 { next-hop $H4; }
    }
    bgp {
        local-as 65001;
        router-id 192.0.2.$3;
        redistribute connected;
        redistribute static;
        filter inside { permit 198.51.100.0/24; permit 2001:db8:2::/64; permit 203.0.113.0/24; }
        neighbor 192.0.2.10 { peer-as 65010; export inside; }
        neighbor 2001:db8:1::10 { peer-as 65010; export inside; }
    }
}
CONF
}
FOLLOW_A="vrrp 20 { address $VIP4/24; address $VIP6/64; follow ${T}a0 vrrp 10; }"
FOLLOW_B="vrrp 20 { address $VIP4/24; address $VIP6/64; follow ${T}b0 vrrp 10; }"
conf "$RUNDIR/r1.conf" a 2 200 "$FOLLOW_A" "${T}a2 { driver afpacket; }" ""
conf "$RUNDIR/r2.conf" b 3 100 "$FOLLOW_B" "" ""
# a commit rewrites the file the router started from, so the way back is a copy
cp "$RUNDIR/r1.conf" "$RUNDIR/r1.follow.conf"
# the rejected one: the spare port (in the configuration from the start, so no
# port is added) joins a bridge domain, the follower goes, and
# the country database it names does not exist
conf "$RUNDIR/r1.bad.conf" a 2 200 "address 198.51.100.7/24;" "${T}a2 { driver afpacket; bridge-domain extra; }" \
	"geoip { country-database /nonexistent/$T.mmdb; }"
# the gateway as an address of the interface's own
conf "$RUNDIR/r1.own.conf" a 2 200 "address $VIP4/24; address $VIP6/64;" "${T}a2 { driver afpacket; }" ""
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
from() { BIRDC show route "$1" all | grep -oE "\[r[12]v[46] " | tr -d '[ ' | sort | tr '\n' ' ' | sed 's/ $//'; }
learned() { [ "$(from 198.51.100.0/24)" = "$1v4" ] && [ "$(from 2001:db8:2::/64)" = "$1v6" ] && [ "$(from 203.0.113.0/24)" = "$1v4" ]; }
up() { [ "$(BIRDC show protocols | grep -cE "^r[12]v[46] .* Established")" = "$1" ]; }
all() { # <socket> <a|b> <state>
	vr_is "$1" ${T}${2}0 10 ipv4 state "$3" && vr_is "$1" ${T}${2}0 10 ipv6 state "$3" &&
		vr_is "$1" irb.0 20 ipv4 state "$3" && vr_is "$1" irb.0 20 ipv6 state "$3"
}
vrrp() { rc "$1" show vrrp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
routes() { rc "$1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rt() { routes "$1" | grep -E "^$2 " | awk '{print $2}' | sort -u | tr '\n' ' ' | sed 's/ $//'; }
is() { [ "$2" = "$3" ] && pass "$1" || fail "$1: [$2], want [$3]"; }
reach() {
	expect_ping "$1: host -> upstream" $T-h 192.0.2.10
	expect_ping6 "$1: host -> upstream, IPv6" $T-h 2001:db8:1::10
	expect_ping "$1: upstream -> host" $U $H4
	expect_ping6 "$1: upstream -> host, IPv6" $U $H6
	expect_ping "$1: upstream -> the network behind the host" $U 203.0.113.1
}
# lost <file> : requests with no answer. Gaps between answered sequence numbers,
# and those after the last answer but for one: the request ping sends as its
# deadline passes is never answered. Only a reply is an answer: an error line
# (Destination Host Unreachable) carries a sequence number too.
# Call it plainly and read L: a subshell cannot wait for the ping.
# Sequence numbers start at 1: the ones before the first answer are lost too.
lost() {
	wait "${_PINGS[$1]}" 2>/dev/null
	L=$(awk -F'icmp_seq=' '/bytes from .*icmp_seq=/ { n = $2 + 0; if (n > last + 1) gaps += n - last - 1; last = n; seen = 1 }
		/packets transmitted/ { split($0, f, " "); sent = f[1] }
		END { if (!seen || !sent) { print -1; exit } tail = sent - last - 1; print gaps + (tail > 0 ? tail : 0) }' "$1")
}

capture $T-sw b0 "-Q in tcp port 179" "$RUNDIR/b0-bgp.pcap"; CAPB=$_CAP_PID
capture $T-sw h0 "arp or icmp6" "$RUNDIR/h0.pcap"; CAPH=$_CAP_PID
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 start"; finish; exit 1; }
P1=$LASTPID
start_teraplane "$RUNDIR/r2.conf" "$S2" || { fail "r2 start"; finish; exit 1; }
innns $U bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)

section "unit 0 of the IRB follows like any other unit"
wait_for 10 all "$S1" a active && pass "r1 is Active on the uplink and on irb.0" || fail "r1: $(rc "$S1" show vrrp | head -6)"
all "$S2" b backup && pass "r2 is Backup on both" || fail "r2: $(rc "$S2" show vrrp | head -6)"
vrrp "$S1" | grep -qE "^irb\.0 +20 " && pass "show vrrp names it irb.0" || fail "show vrrp: $(vrrp "$S1" | head -6)"
is "r1 has both subnets as connected routes" "$(rt "$S1" 198.51.100.0/24) $(rt "$S1" 2001:db8:2::/64)" "connected connected"
is "r2 has neither" "$(rt "$S2" 198.51.100.0/24)$(rt "$S2" 2001:db8:2::/64)" ""
wait_for 30 up 4 && pass "the upstream has its four sessions" || { fail "sessions"; BIRDC show protocols; tail "$RUNDIR/bird.log"; }
wait_for 10 learned r1 && pass "the upstream holds the subnets and the static route from r1 and only from r1" ||
	{ fail "the upstream holds [$(from 198.51.100.0/24)] [$(from 2001:db8:2::/64)] [$(from 203.0.113.0/24)]"; BIRDC show route; }
reach "r1 Active"

section "the static route through the brought subnet"
routes "$S1" | grep -E "^203\.0\.113\.0/24 +static " | grep -q "active" && pass "r1 has it, resolved" || { fail "r1's static route"; routes "$S1" | sed 's/^/      /'; }
R2S=$(routes "$S2" | grep -E "^203\.0\.113\.0/24 +static ")
[ -n "$R2S" ] && pass "r2, the Backup, has it in its routing table" || { fail "r2 has no static route for 203.0.113.0/24"; routes "$S2" | sed 's/^/      /'; }
grep -q "active" <<<"$R2S" && fail "r2, the Backup, has it resolved: $R2S" || pass "and not installed"
sleep 2
is "two seconds on, the upstream still holds it from r1 alone" "$(from 203.0.113.0/24)" "r1v4"

section "a commit that fails half way changes nothing"
BEFORE="$(vrrp "$S1" | awk '$2 ~ /^[0-9]+$/ && $4 ~ /active|backup|init/ {print $1, $2, $3, $4}')"
pingloss $T-h 192.0.2.10 6 "$RUNDIR/ping.bad"
sleep 1
expect_ok "r1: config load" rc "$S1" config load "$RUNDIR/r1.bad.conf"
rc "$S1" show diff >"$RUNDIR/bad.plan" 2>&1
grep -q "${T}a2" "$RUNDIR/bad.plan" && pass "the plan binds the spare port" || { fail "plan"; head -20 "$RUNDIR/bad.plan"; }
if rc "$S1" commit >"$RUNDIR/bad.out" 2>&1; then fail "the commit was accepted"; else pass "the commit is refused"; fi
grep -qE "/nonexistent/$T\.mmdb" "$RUNDIR/bad.out" && pass "for the database that is not there: $(grep -E "mmdb" "$RUNDIR/bad.out" | head -1)" || { fail "the commit was refused for another reason"; sed 's/^/      /' "$RUNDIR/bad.out" | head -5; }
rc "$S1" discard >/dev/null 2>&1
sleep 2
all "$S1" a active && pass "r1 is still Active on the uplink and on irb.0" || fail "r1: $(rc "$S1" show vrrp | head -8)"
is "show vrrp reads as before" "$(vrrp "$S1" | awk '$2 ~ /^[0-9]+$/ && $4 ~ /active|backup|init/ {print $1, $2, $3, $4}')" "$BEFORE"
is "r1 still has both subnets as connected routes" "$(rt "$S1" 198.51.100.0/24) $(rt "$S1" 2001:db8:2::/64)" "connected connected"
routes "$S1" | grep -q "198\.51\.100\.0/24" || fail "the RIB listing has no 198.51.100.0/24: the next check sees nothing"
routes "$S1" | grep -q "198\.51\.100\.7" && fail "the rejected address is in the RIB" || pass "nothing of the rejected address is left"
all "$S2" b backup && pass "r2 did not move" || fail "r2: $(rc "$S2" show vrrp | head -6)"
learned r1 && pass "the upstream still holds all three from r1 alone" || fail "the upstream holds [$(from 198.51.100.0/24)] [$(from 2001:db8:2::/64)] [$(from 203.0.113.0/24)]"
lost "$RUNDIR/ping.bad"; [ "$L" -ge 0 ] && [ "$L" -le 2 ] && pass "pings lost across the refused commit: $L" || fail "pings lost across the refused commit: $L"
reach "after the refused commit"

section "r1 stops: r2 takes all three"
kill -TERM "$P1"
wait_for 5 all "$S2" b active && pass "r2 is Active on the uplink and on irb.0" || fail "r2: $(rc "$S2" show vrrp | head -6)"
wait_for 5 learned r2 && pass "the upstream holds the subnets and the static route from r2" || fail "the upstream holds [$(from 198.51.100.0/24)] [$(from 2001:db8:2::/64)] [$(from 203.0.113.0/24)]"
routes "$S2" | grep -E "^203\.0\.113\.0/24 +static " | grep -q "active" && pass "r2's static route is installed now" || { fail "r2's static route"; routes "$S2" | sed 's/^/      /'; }
reach "r2 Active"
wait_for 10 bash -c "! kill -0 $P1 2>/dev/null"
rm -f "$S1"
start_teraplane "$RUNDIR/r1.conf" "$S1" || { fail "r1 restart"; finish; exit 1; }
wait_for 10 all "$S1" a active && pass "r1 is back and Active" || fail "r1: $(rc "$S1" show vrrp | head -6)"
wait_for 15 learned r1 && pass "the upstream holds all three from r1 alone again" || fail "the upstream holds [$(from 198.51.100.0/24)] [$(from 2001:db8:2::/64)] [$(from 203.0.113.0/24)]"

section "the gateway becomes an address of the interface's own, and a follower again"
pingloss $T-h 192.0.2.10 12 "$RUNDIR/ping.own"
sleep 1
expect_ok "r1: config load" rc "$S1" config load "$RUNDIR/r1.own.conf"
expect_ok "r1: commit, follower to own address" rc "$S1" commit -comment own
vrrp "$S1" | grep -qE "^irb\.0 +20 " && fail "the follower is still listed" || pass "the follower is gone"
# the gateway's MAC is now the interface's own: the router announced it, so the
# host has it without waiting for its entry to expire
mac_of() { ip -n $T-h $1 neigh show "$2" | awk '$4 == "lladdr" { print $5 }'; }
M4=$(mac_of -4 $VIP4); M6=$(mac_of -6 $VIP6)
[ -n "$M4" ] && [ "$M4" != "00:00:5e:00:01:14" ] && pass "the host has the new MAC for $VIP4: $M4" || fail "the host has [$(ip -n $T-h neigh show $VIP4)] for $VIP4"
[ -n "$M6" ] && [ "$M6" != "00:00:5e:00:02:14" ] && pass "and for $VIP6: $M6" || fail "the host has [$(ip -n $T-h -6 neigh show $VIP6)] for $VIP6"
is "the subnets are still connected routes" "$(rt "$S1" 198.51.100.0/24) $(rt "$S1" 2001:db8:2::/64)" "connected connected"
reach "gateway as an own address"
expect_ok "r1: config load" rc "$S1" config load "$RUNDIR/r1.follow.conf"
expect_ok "r1: commit, own address to follower" rc "$S1" commit -comment follow
kill -0 "${_PINGS[$RUNDIR/ping.own]}" 2>/dev/null && pass "the ping ran across both commits" || fail "the ping ended before the second commit: its loss count covers one only"
wait_for 5 all "$S1" a active && pass "the follower is Active" || { fail "the follower is not Active"; vrrp "$S1" | sed 's/^/      /'; rc "$S1" show config 2>/dev/null | grep -A6 "irb" | sed 's/^/      /'; }
is "the subnets are still connected routes" "$(rt "$S1" 198.51.100.0/24) $(rt "$S1" 2001:db8:2::/64)" "connected connected"
reach "gateway as a follower again"
lost "$RUNDIR/ping.own"; [ "$L" -ge 0 ] && [ "$L" -le 25 ] && pass "pings lost across the two commits, of one every 20 ms: $L" || fail "pings lost across the two commits: $L"
learned r1 && pass "the upstream still holds all three from r1 alone" || fail "the upstream holds [$(from 198.51.100.0/24)] [$(from 2001:db8:2::/64)] [$(from 203.0.113.0/24)]"

section "on the wire"
kill $CAPB $CAPH 2>/dev/null; wait $CAPB $CAPH 2>/dev/null
tcpdump -n -v -r "$RUNDIR/b0-bgp.pcap" 'dst host 192.0.2.10 or dst host 2001:db8:1::10' 2>/dev/null >"$RUNDIR/b0-bgp.txt"
info "r2's UPDATE lines naming the three prefixes:"; grep -E "198\.51\.100\.0/24|2001:db8:2::/64|203\.0\.113\.0/24|Withdrawn" "$RUNDIR/b0-bgp.txt" | sed -E 's/^ +//' | uniq -c | sed 's/^/      /' | head -20
is "r2 named 203.0.113.0/24 twice: announced when it took over, withdrawn when it stood down" "$(grep -c "203\.0\.113\.0/24" "$RUNDIR/b0-bgp.txt")" 2
is "and 198.51.100.0/24 twice" "$(grep -c "198\.51\.100\.0/24" "$RUNDIR/b0-bgp.txt")" 2
tcpdump -n -e -r "$RUNDIR/h0.pcap" "arp and arp[6:2] = 2 and src host $VIP4" 2>/dev/null >"$RUNDIR/h0-arp.txt"
info "who answered or announced $VIP4 on the inside LAN: $(awk '{print $2}' "$RUNDIR/h0-arp.txt" | sort | uniq -c | tr '\n' ' ')"
tcpdump -n -e -r "$RUNDIR/h0.pcap" "arp and arp[6:2] = 1 and arp[14:4] = arp[24:4] and src host $VIP4 and not ether src 00:00:5e:00:01:14" 2>/dev/null >"$RUNDIR/h0-garp.txt"
is "the interface's own MAC announced $VIP4 once, when it became an address of its own" "$(wc -l <"$RUNDIR/h0-garp.txt")" 1
is "the address of the refused commit was never on the wire" "$(tcpdump -n -r "$RUNDIR/h0.pcap" "arp and (src host 198.51.100.7 or dst host 198.51.100.7)" 2>/dev/null | wc -l)" 0
tcpdump -n -e -r "$RUNDIR/h0.pcap" "icmp6 and ip6[40] = 136 and dst host ff02::1 and not ether src 00:00:5e:00:02:14" 2>/dev/null | grep -c "tgt is $VIP6" >"$RUNDIR/h0-na.txt"
[ "$(cat "$RUNDIR/h0-na.txt")" -ge 1 ] && pass "and $VIP6, in an unsolicited neighbor advertisement" || fail "no unsolicited advertisement for $VIP6 from the interface's own MAC"
VG=$(tcpdump -n -e -r "$RUNDIR/h0.pcap" "arp and arp[14:4] = arp[24:4] and src host $VIP4 and ether src 00:00:5e:00:01:14 and ether dst ff:ff:ff:ff:ff:ff" 2>/dev/null | wc -l)
[ "$VG" -ge 1 ] && pass "the virtual MAC of VRID 20 announced the gateway, in gratuitous ARPs to the whole LAN: $VG" || fail "no gratuitous ARP from the virtual MAC"
for s in "$S1" "$S2"; do
	rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]" && fail "panics" || pass "no panic"
done
grep -l "command not found" "$RUNDIR"/*.log 2>/dev/null | head -1 | grep -q . && fail "a command of the lab was not found" || pass "every command of the lab ran"

finish
