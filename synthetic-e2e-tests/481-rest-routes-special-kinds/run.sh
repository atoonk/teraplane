#!/usr/bin/env bash
# 481 - the REST route API meeting routes it cannot itself create.
#
# POST /v1/routes and /v1/routes:batch write next-hop routes and, with
# "discard": true, discard routes. The config also holds next-table leaks and
# routes into a tunnel, and the API can overwrite, delete and replace those. Each of those is a change of
# route KIND under a live table (a discard becomes an adjacency, a leak is
# withdrawn, a tunnel route is replaced), done by a client that never saw the
# config. The lab checks that forwarding follows every one of them, and that a
# client echoing back what GET /v1/state/routes printed for such a route is
# refused cleanly (400) instead of installing something else.
#
#   hostA 10.0.0.10 - a  teraplane  b - hostB 10.9.0.2 (owns 10.20/21/22/23.0.10)
#                        table red: c - hostC 10.8.0.2 (owns 10.21.0.10 too)
source "$(dirname "$0")/../lib/common.sh"
T=e481
SOCK="$RUNDIR/$T.sock"
J() { curl -s -o "$RUNDIR/resp.json" -w '%{http_code}' --unix-socket "$SOCK" "$@"; }
PJ() { J -X POST -H 'content-type: application/json' "$@"; }
resp() { tr -d '\n' <"$RUNDIR/resp.json" | cut -c1-240; }

section "Topology"
nsadd $T-a; nsadd $T-b; nsadd $T-c
vlink ${T}a $T-a eth0; vlink ${T}b $T-b eth0; vlink ${T}c $T-c eth0
innns $T-a ip addr add 10.0.0.10/24 dev eth0; innns $T-a ip route add default via 10.0.0.1
innns $T-b ip addr add 10.9.0.2/24 dev eth0;  innns $T-b ip route add default via 10.9.0.1
innns $T-c ip addr add 10.8.0.2/24 dev eth0;  innns $T-c ip route add default via 10.8.0.1
for n in 20 21 22 23; do innns $T-b ip addr add 10.$n.0.10/32 dev eth0; done
innns $T-c ip addr add 10.21.0.10/32 dev eth0
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; }
    ${T}b { driver afpacket; address 10.9.0.1/24; }
    ${T}c { driver afpacket; address 10.8.0.1/24; table red; }
    gre0  { tunnel { source 10.9.0.1; destination 10.9.0.99; } }
}
routing {
    table main {
        route 10.20.0.0/24 { discard; }
        route 10.21.0.0/24 { next-table red; }
        route 10.22.0.0/24 { tunnel gre0; }
    }
    table red {
        route 10.21.0.0/24 { next-hop 10.8.0.2; }
        route 10.0.0.0/24  { next-table main; }
    }
}
EOF
# The daemon boots from a copy. A commit rewrites the file the daemon was
# started with, so after the first API write teraplane.conf itself would hold the
# API's routes, and "load teraplane.conf, commit" further down would restore nothing.
cp "$RUNDIR/teraplane.conf" "$RUNDIR/boot.conf"
start_teraplane "$RUNDIR/boot.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
disc() { rc "$SOCK" show counters 2>/dev/null | awk '$1=="drop" && $2=="discard-route" {v=$3} END{print v+0}'; }
# who <ip>: which host answers for the address, by the TTL-independent trick of
# asking each host whether it saw the echo request.
seen_by() { # <ns> <ip>
	local ns="$1" ip="$2" CAP="$RUNDIR/seen-$1-${2//./-}.pcap"
	capture "$ns" eth0 "icmp and dst host $ip" "$CAP"
	innns $T-a ping -c2 -i0.2 -W1 "$ip" >/dev/null 2>&1
	stop_capture
	tcpdump -n -r "$CAP" 2>/dev/null | grep -q "ICMP echo request"
}

section "At boot: the three special routes do what the config says"
d0=$(disc)
expect_fail "10.20.0.10 (discard) does not answer" innns $T-a ping -c2 -i0.2 -W1 10.20.0.10
[ "$(disc)" -gt "$d0" ] && pass "and the drop is counted as discard-route" || fail "discard-route did not move ($d0 -> $(disc))"
expect_ping "10.21.0.10 (next-table red) answers" $T-a 10.21.0.10
seen_by $T-c 10.21.0.10 && pass "and it is hostC, in table red, that answers" || fail "hostC never saw the echo"
expect_fail "10.22.0.10 (into a tunnel with no far end) does not answer" innns $T-a ping -c2 -i0.2 -W1 10.22.0.10
code=$(J "http://x/v1/state/routes"); info "GET /v1/state/routes -> $code"
python3 - "$RUNDIR/resp.json" >"$RUNDIR/kinds.txt" 2>&1 <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
rows = d.get("result") or []
for r in rows:
    if r.get("table") == "main" and r.get("prefix", "").startswith(("10.20.", "10.21.", "10.22.")):
        print(r.get("prefix"), "nextHop=%r" % r.get("nextHop"), "interface=%r" % r.get("interface"), "origin=%r" % r.get("origin"))
PYEOF
while read -r l; do info "state: $l"; done <"$RUNDIR/kinds.txt"
[ "$(wc -l <"$RUNDIR/kinds.txt")" -eq 3 ] && pass "the state lists all three special routes" || fail "the state lists $(wc -l <"$RUNDIR/kinds.txt") of the 3 special routes"

section "Echoing a special route back is refused, and changes nothing"
for nh in discard "next-table red" "tunnel gre0" gre0 ""; do
	g0=$(rc "$SOCK" -json status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("generation",""))' 2>/dev/null)
	code=$(PJ -d "{\"table\":\"main\",\"prefix\":\"10.23.0.0/24\",\"nextHop\":\"$nh\"}" "http://x/v1/routes")
	[ "$code" = 400 ] && pass "POST nextHop \"$nh\" -> 400 ($(resp))" || fail "POST nextHop \"$nh\" -> $code ($(resp))"
	g1=$(rc "$SOCK" -json status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("generation",""))' 2>/dev/null)
	[ -n "$g0" ] && [ "$g0" = "$g1" ] && pass "  and no commit was made (generation $g0)" || fail "  generation moved $g0 -> $g1"
done
expect_noshow "no 10.23.0.0/24 route appeared" "$SOCK" "10.23.0.0/24" -- show routes
code=$(PJ -d '{"table":"main","routes":[{"prefix":"10.23.0.0/24","nextHop":"10.9.0.2"},{"prefix":"10.20.0.0/24","nextHop":"discard"}]}' "http://x/v1/routes:batch")
[ "$code" = 400 ] && pass "a batch holding one such route is refused whole (400)" || fail "batch -> $code ($(resp))"
expect_noshow "and its good route did not leak in" "$SOCK" "10.23.0.0/24" -- show routes

section "POST over a discard route: it becomes a next-hop route and forwards"
code=$(PJ -d '{"table":"main","prefix":"10.20.0.0/24","nextHop":"10.9.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] && pass "POST over the discard -> 201" || fail "POST over the discard -> $code ($(resp))"
expect_ping "10.20.0.10 now answers" $T-a 10.20.0.10
d1=$(disc); innns $T-a ping -c3 -i0.2 -W1 10.20.0.10 >/dev/null 2>&1
[ "$(disc)" -eq "$d1" ] && pass "and discard-route no longer counts it" || fail "discard-route still moves ($d1 -> $(disc))"
expect_noshow "show route no longer says discard for it" "$SOCK" "discard" -- show route 10.20.0.10

section "POST over a next-table leak: the lookup stays in main"
code=$(PJ -d '{"table":"main","prefix":"10.21.0.0/24","nextHop":"10.9.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] && pass "POST over the leak -> 201" || fail "POST over the leak -> $code ($(resp))"
expect_ping "10.21.0.10 answers" $T-a 10.21.0.10
seen_by $T-b 10.21.0.10 && pass "hostB (main) now receives it" || fail "hostB never saw the echo"
seen_by $T-c 10.21.0.10 && fail "hostC (red) still receives it: the leak is still in the FIB" || pass "hostC (red) no longer receives it"

section "POST over a tunnel route: it leaves the tunnel"
code=$(PJ -d '{"table":"main","prefix":"10.22.0.0/24","nextHop":"10.9.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] && pass "POST over the tunnel route -> 201" || fail "POST over the tunnel route -> $code ($(resp))"
expect_ping "10.22.0.10 now answers, plain" $T-a 10.22.0.10
CAP="$RUNDIR/b-gre.pcap"; capture $T-b eth0 "ip proto 47" "$CAP"
innns $T-a ping -c3 -i0.2 -W1 10.22.0.10 >/dev/null 2>&1; stop_capture
[ "$(tcpdump -n -r "$CAP" 2>/dev/null | wc -l)" -eq 0 ] && pass "nothing is GRE-encapsulated any more" || fail "GRE packets still leave for the old tunnel"

section "The config agrees with the FIB (what a restart would boot)"
rc "$SOCK" show config >"$RUNDIR/running.conf" 2>/dev/null
for p in 10.20.0.0/24 10.21.0.0/24 10.22.0.0/24; do
	line=$(sed 's/\x1b\[[0-9;]*m//g' "$RUNDIR/running.conf" | tr -s ' \n' ' ' | grep -oE "route $p \{[^}]*\}" | head -1)
	if grep -q "next-hop 10.9.0.2" <<<"$line" && ! grep -qE "discard|next-table|tunnel" <<<"$line"; then pass "running config: $line"
	else fail "running config for $p reads: ${line:-<nothing>}"; fi
done

section "DELETE of each kind (restored by commit first), and forwarding follows"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "restore the special routes" 2>&1); crc=$?
[ "$crc" -eq 0 ] && pass "the boot config is committed back" || fail "restore commit: $out"
expect_fail "10.20.0.10 is a discard again" innns $T-a ping -c2 -i0.2 -W1 10.20.0.10
seen_by $T-c 10.21.0.10 && pass "10.21.0.10 leaks to red again" || fail "the leak did not come back"
# A covering route, so "deleted" shows as "follows the covering route".
code=$(PJ -d '{"table":"main","prefix":"10.16.0.0/12","nextHop":"10.9.0.2"}' "http://x/v1/routes")
[ "$code" = 201 ] && pass "covering 10.16.0.0/12 via hostB added -> 201" || fail "covering route -> $code ($(resp))"
expect_fail "the discard still wins over the covering route" innns $T-a ping -c2 -i0.2 -W1 10.20.0.10
for p in 10.20.0.0 10.21.0.0 10.22.0.0; do
	code=$(J -X DELETE "http://x/v1/routes/main/$p%2f24")
	[ "$code" = 200 ] && pass "DELETE $p/24 -> 200" || fail "DELETE $p/24 -> $code ($(resp))"
done
expect_ping "10.20.0.10 follows the covering route" $T-a 10.20.0.10
expect_ping "10.22.0.10 follows the covering route" $T-a 10.22.0.10
seen_by $T-b 10.21.0.10 && pass "10.21.0.10 follows the covering route to hostB" || fail "hostB never saw 10.21.0.10"
seen_by $T-c 10.21.0.10 && fail "10.21.0.10 still leaks to red after the DELETE" || pass "and no longer leaks to red"
code=$(J -X DELETE "http://x/v1/routes/main/10.20.0.0%2f24")
[ "$code" = 404 ] && pass "a second DELETE is a 404" || fail "second DELETE -> $code"

section "replace:true clears special routes with the rest"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment "restore again" >/dev/null 2>&1
expect_fail "10.20.0.10 is a discard again" innns $T-a ping -c2 -i0.2 -W1 10.20.0.10
code=$(PJ -d '{"table":"main","replace":true,"routes":[{"prefix":"10.16.0.0/12","nextHop":"10.9.0.2"}]}' "http://x/v1/routes:batch")
[ "$code" = 200 ] && pass "replace batch -> 200" || fail "replace batch -> $code ($(resp))"
expect_ping "10.20.0.10 forwards (the discard is gone)" $T-a 10.20.0.10
expect_ping "10.22.0.10 forwards (the tunnel route is gone)" $T-a 10.22.0.10
seen_by $T-c 10.21.0.10 && fail "the leak survived replace:true" || pass "the leak is gone"
for k in discard next-table tunnel; do
	n=$(rc "$SOCK" show routes 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="main" || NF' | grep -E "^ *(main +)?10\.2[0-2]\." | grep -c "$k")
	[ "$n" -eq 0 ] && pass "show routes holds no $k row for the three prefixes" || fail "show routes still holds $n $k row(s)"
done
code=$(J "http://x/v1/state/routes?table=red")
redn=$(python3 -c '
import json, sys
rows = json.load(open(sys.argv[1])).get("result") or []
want = {"10.21.0.0/24": "10.8.0.2", "10.0.0.0/24": "next-table main"}
print(sum(1 for r in rows if r.get("prefix") in want and want[r["prefix"]] == r.get("nextHop")))' "$RUNDIR/resp.json" 2>/dev/null)
[ "$redn" = 2 ] && pass "table red still holds its next-hop route and its leak (replace names one table)" || fail "table red lost routes to a replace of main ($redn of 2 left)"
expect_ping "hostC still reaches its gateway in red" $T-c 10.8.0.1

section "discard through the API: automation pulls a destination off the air"
expect_ping "10.23.0.10 forwards under the covering route first" $T-a 10.23.0.10
code=$(PJ -d '{"table":"main","prefix":"10.23.0.0/24","discard":true}' "http://x/v1/routes")
[ "$code" = 201 ] && pass "POST discard:true -> 201" || fail "POST discard:true -> $code ($(resp))"
d2=$(disc)
expect_fail "10.23.0.10 is now dropped" innns $T-a ping -c3 -i0.2 -W1 10.23.0.10
[ "$(disc)" -gt "$d2" ] && pass "and counted as discard-route ($d2 -> $(disc))" || fail "discard-route did not move ($d2 -> $(disc))"
code=$(J "http://x/v1/state/routes?table=main")
python3 -c '
import json, sys
rows = json.load(open(sys.argv[1])).get("result") or []
sys.exit(0 if any(r.get("prefix") == "10.23.0.0/24" and r.get("nextHop") == "discard" for r in rows) else 1)' "$RUNDIR/resp.json" \
	&& pass "the state lists it as a discard route" || fail "the state does not show 10.23.0.0/24 as discard"
code=$(PJ -d '{"table":"main","prefix":"10.24.0.0/24","discard":true,"nextHop":"10.9.0.2"}' "http://x/v1/routes")
[ "$code" = 400 ] && pass "discard together with a nextHop -> 400 ($(resp))" || fail "discard plus nextHop -> $code ($(resp))"
code=$(J -X DELETE "http://x/v1/routes/main/10.23.0.0%2f24")
[ "$code" = 200 ] && pass "DELETE of the API discard -> 200" || fail "DELETE -> $code ($(resp))"
expect_ping "10.23.0.10 forwards again" $T-a 10.23.0.10

section "sanity"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
