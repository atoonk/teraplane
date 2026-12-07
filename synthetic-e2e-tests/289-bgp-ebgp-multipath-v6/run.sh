#!/usr/bin/env bash
# 289 - IPv6 version of 288: two eBGP peers advertise the same IPv6 prefix; peer-B
# prepends its AS so peer-A (shorter AS-path) wins; teraplane installs one copy (bgp/20)
# via peer-A and forwards to a host that lives only behind peer-A.
#
#   peer-A 2001:db8:1::2 (AS 65010, AS-path len 1, hosts 2001:db8:a::1) --e289i 2001:db8:1::1  teraplane
#   peer-B 2001:db8:2::2 (AS 65020, AS-path len 3)                      --e289j 2001:db8:2::1
#   client 2001:db8:3::2                                                --e289k 2001:db8:3::1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e289
SOCK="$RUNDIR/$T.sock"
v6() { innns "$1" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 2>/dev/null; innns "$1" ip -6 addr add "$2" dev eth0 nodad; }

section "Topology"
nsadd $T-a; vlink ${T}i $T-a eth0; v6 $T-a 2001:db8:1::2/64
innns $T-a ip -6 addr add 2001:db8:a::1/128 dev eth0 nodad
innns $T-a ip -6 route add default via 2001:db8:1::1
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
        neighbor 2001:db8:1::2 { peer-as 65010; import accept-all; }
        neighbor 2001:db8:2::2 { peer-as 65020; import accept-all; }
    }
}
EOF

cat >"$RUNDIR/bird-a.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static { ipv6; route 2001:db8:a::/48 blackhole; }
protocol bgp teraplane {
    local as 65010; neighbor 2001:db8:1::1 as 65001;
    ipv6 { import all; export where source = RTS_STATIC; };
}
EOF
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.0.0.11;
protocol device { }
protocol static { ipv6; route 2001:db8:a::/48 blackhole; }
protocol bgp teraplane {
    local as 65020; neighbor 2001:db8:2::1 as 65001;
    ipv6 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65020); bgp_path.prepend(65020); accept; } reject; }; };
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for pair in "a 2001:db8:1::1" "b 2001:db8:2::1" "c 2001:db8:3::1"; do set -- $pair; innns $T-$1 ping6 -c1 -W1 $2 >/dev/null 2>&1; done
innns $T-a bird -f -c "$RUNDIR/bird-a.conf" -s "$RUNDIR/bird-a.ctl" >"$RUNDIR/bird-a.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both eBGP sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both eBGP v6 sessions ESTABLISHED" || { fail "sessions not up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "one copy installed via the shorter-AS-path peer (A) as bgp/20"
ok=""; for i in $(seq 1 40); do rib | grep -qiE "^2001:db8:a::/48[[:space:]]+bgp[[:space:]]+20.*2001:db8:1::2" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "2001:db8:a::/48 via peer-A as bgp/20" || { fail "wrong winner/source"; rib|grep -i db8:a|sed 's/^/  /'; }
n=$(rib | grep -ciE "^2001:db8:a::/48[[:space:]]")
[ "$n" = "1" ] && pass "installed exactly once" || { fail "installed $n times"; rib|grep -i db8:a|sed 's/^/  /'; }

section "DATA PLANE: client forwards to a host that exists ONLY behind peer-A"
expect_ping6 "client -> 2001:db8:a::1 (peer-A only)" $T-c 2001:db8:a::1

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
