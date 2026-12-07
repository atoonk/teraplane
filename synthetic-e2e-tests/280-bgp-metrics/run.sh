#!/usr/bin/env bash
# 280 - the Prometheus exporter's BGP metrics, for IPv4 AND IPv6. teraplane peers with
# a v4 BIRD and a v6 BIRD at the same time (dual-stack, listening on both), each
# advertising two prefixes of which one is denied by an import filter. We scrape
# /metrics and assert the per-neighbor gauges (up / received / accepted / rejected)
# are correct for both families.
#
#   BIRD v4 10.0.0.10        --veth-- e280i 10.0.0.1      (teraplane + metrics :19280)
#   BIRD v6 2001:db8:2::2    --veth-- e280j 2001:db8:2::1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e280
SOCK="$RUNDIR/$T.sock"
MADDR="127.0.0.1:19280"

section "Topology: a v4 peer + a v6 peer (dual-stack), metrics enabled"
nsadd $T-4; nsadd $T-6
vlink ${T}i $T-4 eth0
vlink ${T}j $T-6 eth0
innns $T-4 ip addr add 10.0.0.10/24 dev eth0
innns $T-4 ip route add default via 10.0.0.1
innns $T-6 ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad
innns $T-6 ip -6 route add default via 2001:db8:2::1

cat >"$RUNDIR/bird4.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv4; route 192.0.2.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol bgp teraplane { local as 65010; neighbor 10.0.0.1 as 65001; ipv4 { import all; export all; }; }
EOF
cat >"$RUNDIR/bird6.conf" <<EOF
router id 10.0.0.20;
protocol device { }
protocol static { ipv6; route 2001:db8:a::/48 blackhole; route 2001:db8:b::/48 blackhole; }
protocol bgp teraplane { local 2001:db8:2::2 as 65020; neighbor 2001:db8:2::1 as 65001; ipv6 { import all; export all; }; }
EOF

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; metrics { listen 127.0.0.1; port 19280; } }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 2001:db8:2::1/64; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter v4in { deny 198.51.100.0/24; permit 0.0.0.0/0 orlonger; }
        filter v6in { deny 2001:db8:b::/48;  permit ::/0 orlonger; }
        neighbor 10.0.0.10     { peer-as 65010; import v4in; }
        neighbor 2001:db8:2::2 { peer-as 65020; import v6in; }
    }
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-4 ping   -c1 -W1 10.0.0.1     >/dev/null 2>&1
innns $T-6 ping -6 -c1 -W1 2001:db8:2::1 >/dev/null 2>&1
innns $T-4 bird -f -c "$RUNDIR/bird4.conf" -s "$RUNDIR/b4.ctl" >"$RUNDIR/bird4.log" 2>&1 & _PIDS+=($!)
innns $T-6 bird -f -c "$RUNDIR/bird6.conf" -s "$RUNDIR/b6.ctl" >"$RUNDIR/bird6.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
mget() { curl -s --max-time 2 "http://$MADDR/metrics"; }
# metric <name> <neighbor> : value of teraplane_bgp_<name>{neighbor="<neighbor>",...}
metric() { mget | grep -E "^teraplane_bgp_$1\{neighbor=\"$2\"" | awk '{print $NF}'; }

section "both sessions establish"
for i in $(seq 1 60); do
	[ "$(bgp | grep -cE 'ESTABLISHED')" = 2 ] && break; sleep 0.5
done
[ "$(bgp | grep -cE 'ESTABLISHED')" = 2 ] && pass "v4 + v6 sessions ESTABLISHED" || { fail "sessions not up"; bgp | sed 's/^/  bgp: /'; finish; exit 1; }

section "the exporter serves a well-formed /metrics with BGP families"
M=$(mget)
[ -n "$M" ] && pass "/metrics reachable on $MADDR" || { fail "no /metrics"; finish; exit 1; }
echo "$M" | grep -q "^# TYPE teraplane_bgp_neighbor_up gauge" && pass "teraplane_bgp_neighbor_up declared" || fail "no bgp metric HELP/TYPE"

# wait for the route counts to converge (exporter reads live state each scrape)
for i in $(seq 1 40); do [ "$(metric routes_received 10.0.0.10)" = 2 ] && [ "$(metric routes_received 2001:db8:2::2)" = 2 ] && break; sleep 0.25; done

section "IPv4 peer metrics"
[ "$(metric neighbor_up 10.0.0.10)" = 1 ]      && pass "v4 neighbor_up = 1"       || fail "v4 up=$(metric neighbor_up 10.0.0.10)"
[ "$(metric routes_received 10.0.0.10)" = 2 ]  && pass "v4 routes_received = 2"   || fail "v4 received=$(metric routes_received 10.0.0.10)"
[ "$(metric routes_accepted 10.0.0.10)" = 1 ]  && pass "v4 routes_accepted = 1"   || fail "v4 accepted=$(metric routes_accepted 10.0.0.10)"
[ "$(metric routes_rejected 10.0.0.10)" = 1 ]  && pass "v4 routes_rejected = 1 (import filter)" || fail "v4 rejected=$(metric routes_rejected 10.0.0.10)"

section "IPv6 peer metrics"
[ "$(metric neighbor_up 2001:db8:2::2)" = 1 ]     && pass "v6 neighbor_up = 1"     || fail "v6 up=$(metric neighbor_up 2001:db8:2::2)"
[ "$(metric routes_received 2001:db8:2::2)" = 2 ] && pass "v6 routes_received = 2" || fail "v6 received=$(metric routes_received 2001:db8:2::2)"
[ "$(metric routes_accepted 2001:db8:2::2)" = 1 ] && pass "v6 routes_accepted = 1" || fail "v6 accepted=$(metric routes_accepted 2001:db8:2::2)"
[ "$(metric routes_rejected 2001:db8:2::2)" = 1 ] && pass "v6 routes_rejected = 1 (import filter)" || fail "v6 rejected=$(metric routes_rejected 2001:db8:2::2)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
