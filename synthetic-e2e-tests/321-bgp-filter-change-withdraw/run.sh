#!/usr/bin/env bash
# 321 - tightening a filter must WITHDRAW what it no longer permits, in BOTH
# directions. The classic stale-route bug is a filter change that only affects NEW
# updates and leaves the old ones in place.
#
# IMPORT: a peer advertises two prefixes, both accepted; we add a deny for one and
# commit -- it must disappear from the RIB while the other stays, and loosening the
# filter again must bring it back.
#
# EXPORT is the half that matters more and was never covered. teraplane redistributes
# two prefixes to the peer; we then deny one on export and commit. It must be
# WITHDRAWN from the peer's table. Upstream gobgp does not do this at all: a soft
# reset out re-runs the export policy and simply stops sending what no longer
# passes, so the peer went on announcing a prefix the operator had just forbidden
# until the session bounced. That is a leak that outlives the commit meant to stop
# it, which is why the fork carries SoftResetOutWithdrawsFiltered.
#
#   peer 10.0.0.10 (AS 65011): 203.0.113.0/24, 198.51.100.0/24  --e321i 10.0.0.1  teraplane
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e321
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-1; vlink ${T}i $T-1 eth0
nsadd $T-2; vlink ${T}j $T-2 eth0
innns $T-2 ip addr add 192.0.2.9/24 dev eth0
innns $T-1 ip addr add 10.0.0.10/24 dev eth0
innns $T-1 ip route add default via 10.0.0.1

apply() { # <import-filter-body> [<export-filter-body>]
	cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 192.0.2.1/24; }
}
routing {
    table main {
        route 172.16.9.0/24 { next-hop 10.0.0.10; }
    }
    bgp {
 local-as 65001; router-id 10.0.0.1;
        redistribute static;
        redistribute connected;
        filter cust {
$1
        }
        filter out {
${2:-            permit 0.0.0.0/0 orlonger;}
        }
        neighbor 10.0.0.10 { peer-as 65011; import cust; export out; }
    }
}
EOF
}
ACCEPT_ALL="            permit 0.0.0.0/0 orlonger;"
DENY_ONE="            deny 198.51.100.0/24;
            permit 0.0.0.0/0 orlonger;"

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane { local as 65011; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF

apply "$ACCEPT_ALL"
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-1 ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-1 bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
has() { for i in $(seq 1 40); do rib | grep -qE "^$1[[:space:]]+bgp" && return 0; sleep 0.25; done; return 1; }
gone() { for i in $(seq 1 40); do rib | grep -qE "^$1[[:space:]]+bgp" || return 0; sleep 0.25; done; return 1; }
reload() { apply "$1" "${3:-}"; rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1; rc "$SOCK" commit -comment "$2" >/dev/null 2>&1; sleep 1.5; }
BIRDC() { innns $T-1 birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
# peerhas/peergone: does the PEER's table hold this prefix (what is really on the wire)?
peerhas()  { for i in $(seq 1 40); do BIRDC show route | grep -qE "$1" && return 0; sleep 0.25; done; return 1; }
peergone() { for i in $(seq 1 40); do BIRDC show route | grep -qE "$1" || return 0; sleep 0.25; done; return 1; }

section "both prefixes accepted initially"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "session ESTABLISHED" || { fail "no session"; finish; exit 1; }
has "203\.0\.113\.0/24"  && pass "203.0.113.0/24 accepted" || fail "203 missing"
has "198\.51\.100\.0/24" && pass "198.51.100.0/24 accepted" || fail "198 missing"

section "tighten the filter (deny 198.51.100.0/24) + commit -> it is WITHDRAWN from the RIB"
reload "$DENY_ONE" tighten
gone "198\.51\.100\.0/24" && pass "198.51.100.0/24 withdrawn after the deny (soft refresh re-applied)" || { fail "STALE: 198.51.100.0/24 lingered after being denied"; rib|grep bgp|sed 's/^/  /'; }
rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && pass "203.0.113.0/24 still accepted" || fail "203 wrongly withdrawn"

section "loosen the filter again -> the denied prefix comes back"
reload "$ACCEPT_ALL" loosen
has "198\.51\.100\.0/24" && pass "198.51.100.0/24 re-accepted after loosening" || fail "198 did not come back"

section "EXPORT: the peer receives what we redistribute"
peerhas "172\.16\.9\.0/24"  && pass "peer received 172.16.9.0/24 (redistributed static)" || { fail "peer never received the static"; BIRDC show route | sed 's/^/  bird: /'; }
peerhas "192\.0\.2\.0/24"   && pass "peer received 192.0.2.0/24 (redistributed connected)" || fail "peer never received the connected route"

section "EXPORT: tighten (deny 172.16.9.0/24) -> the peer must LOSE it"
# The bug this pins: upstream gobgp stops SENDING a route the export filter no
# longer permits but never withdraws it, so the peer keeps announcing a prefix
# that is now forbidden -- with nothing to clear it but a session bounce.
reload "$ACCEPT_ALL" export-tighten "            deny 172.16.9.0/24;
            permit 0.0.0.0/0 orlonger;"
peergone "172\.16\.9\.0/24" && pass "172.16.9.0/24 WITHDRAWN from the peer after the export deny" || { fail "LEAK: the peer still holds 172.16.9.0/24 after the export filter denied it"; BIRDC show route | sed 's/^/  bird: /'; }
peerhas "192\.0\.2\.0/24"   && pass "192.0.2.0/24 still advertised (only the denied one went)" || fail "the permitted route was withdrawn too"

section "EXPORT: loosen again -> it comes back"
reload "$ACCEPT_ALL" export-loosen
peerhas "172\.16\.9\.0/24" && pass "172.16.9.0/24 re-advertised after loosening" || fail "the route did not come back"

section "the session never bounced (a filter change is not a session event)"
UP=$(rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "10\.0\.0\.10" | grep -c ESTABLISHED)
[ "$UP" = "1" ] && pass "session still ESTABLISHED after four filter commits" || fail "session did not survive the filter changes"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
