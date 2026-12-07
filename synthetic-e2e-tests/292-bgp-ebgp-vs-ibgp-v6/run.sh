#!/usr/bin/env bash
# 292 - IPv6 version of 291: eBGP preferred over iBGP at equal AS-path length. teraplane
# installs the eBGP path (bgp/20), not the iBGP one (bgp-ibgp/200), and forwards to
# a host that lives only behind the eBGP peer.
#
#   eBGP peer 2001:db8:1::2 (AS 65002, hosts 2001:db8:a::1) --e292i 2001:db8:1::1  teraplane
#   iBGP peer 2001:db8:2::2 (AS 65001, AS-path len 1)        --e292j 2001:db8:2::1
#   client 2001:db8:3::2                                     --e292k 2001:db8:3::1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e292
SOCK="$RUNDIR/$T.sock"
v6() { innns "$1" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 2>/dev/null; innns "$1" ip -6 addr add "$2" dev eth0 nodad; }

section "Topology"
nsadd $T-e; vlink ${T}i $T-e eth0; v6 $T-e 2001:db8:1::2/64
innns $T-e ip -6 addr add 2001:db8:a::1/128 dev eth0 nodad
innns $T-e ip -6 route add default via 2001:db8:1::1
nsadd $T-b; vlink ${T}j $T-b eth0; v6 $T-b 2001:db8:2::2/64
innns $T-b ip -6 route add default via 2001:db8:2::1
nsadd $T-c; vlink ${T}k $T-c eth0; v6 $T-c 2001:db8:3::2/64
innns $T-c ip -6 route add default via 2001:db8:3::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 2001:db8:1::1/64; }
    ${T}j { driver afpacket; address 2001:db8:2::1/64; }
    ${T}k { driver afpacket; address 2001:db8:3::1/64; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit ::/0 orlonger; }
        neighbor 2001:db8:1::2 { peer-as 65002; import accept-all; }   # eBGP
        neighbor 2001:db8:2::2 { peer-as 65001; import accept-all; }   # iBGP
    }
}
EOF

cat >"$RUNDIR/bird-e.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv6; route 2001:db8:a::/48 blackhole; }
protocol bgp teraplane {
    local as 65002; neighbor 2001:db8:1::1 as 65001;
    ipv6 { import all; export where source = RTS_STATIC; };
}
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.0.11;
protocol device { }
protocol static { ipv6; route 2001:db8:a::/48 blackhole; }
protocol bgp teraplane {
    local as 65001; neighbor 2001:db8:2::1 as 65001;
    ipv6 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65099); accept; } reject; }; next hop self; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "e 2001:db8:1::1" "b 2001:db8:2::1" "c 2001:db8:3::1"; do set -- $pair; innns $T-$1 ping6 -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-e bird -f -c "$RUNDIR/bird-e.conf" -s "$RUNDIR/bird-e.ctl" >"$RUNDIR/bird-e.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both v6 sessions ESTABLISHED (1 eBGP + 1 iBGP)" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "eBGP beats iBGP at equal AS-path -> bgp/20 via the eBGP peer"
ok=""; for i in $(seq 1 40); do rib | grep -qiE "^2001:db8:a::/48[[:space:]]+bgp[[:space:]]+20.*2001:db8:1::2" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "2001:db8:a::/48 via eBGP peer as bgp/20" || { fail "eBGP did not win"; rib|grep -i db8:a|sed 's/^/  /'; }
if rib | grep -qiE "^2001:db8:a::/48[[:space:]]+bgp-ibgp"; then fail "wrongly present as bgp-ibgp"; else pass "not installed as bgp-ibgp (iBGP lost)"; fi

section "DATA PLANE: forwards to a host that exists ONLY behind the eBGP peer"
expect_ping6 "client -> 2001:db8:a::1 (via eBGP peer)" $T-c 2001:db8:a::1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
