#!/usr/bin/env bash
# 301 - one dual-stack speaker, per-family best-path is independent and correct. An
# eBGP router (AS 65002) and an iBGP router (AS 65001) each run a v4 and a v6 session
# to teraplane and both advertise a v4 prefix and a v6 prefix (iBGP prepends to equalise
# AS-path). For EACH family independently, eBGP must win: the v4 prefix installs as
# bgp/20 via the eBGP v4 peer and the v6 prefix as bgp/20 via the eBGP v6 peer --
# neither family as bgp-ibgp. Separate routers (distinct router-ids) on separate
# links, so the two decisions are genuinely independent.
#
#   eBGP router 10.0.0.10 / 2001:db8:1::2 (AS 65002) --e301i 10.0.0.1 / 2001:db8:1::1  teraplane
#   iBGP router 10.0.1.10 / 2001:db8:2::2 (AS 65001) --e301j 10.0.1.1 / 2001:db8:2::1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e301
SOCK="$RUNDIR/$T.sock"

section "Topology: separate eBGP and iBGP routers, each dual-stack"
nsadd $T-e; vlink ${T}i $T-e eth0
innns $T-e sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 2>/dev/null
innns $T-e ip addr add 10.0.0.10/24 dev eth0
innns $T-e ip -6 addr add 2001:db8:1::2/64 dev eth0 nodad
innns $T-e ip route add default via 10.0.0.1
innns $T-e ip -6 route add default via 2001:db8:1::1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 2>/dev/null
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad
innns $T-b ip route add default via 10.0.1.1
innns $T-b ip -6 route add default via 2001:db8:2::1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; address 2001:db8:1::1/64; }
    ${T}j { driver afpacket; address 10.0.1.1/24; address 2001:db8:2::1/64; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; permit ::/0 orlonger; }
        neighbor 10.0.0.10   { peer-as 65002; import accept-all; }   # eBGP v4
        neighbor 2001:db8:1::2 { peer-as 65002; import accept-all; } # eBGP v6
        neighbor 10.0.1.10   { peer-as 65001; import accept-all; }   # iBGP v4
        neighbor 2001:db8:2::2 { peer-as 65001; import accept-all; } # iBGP v6
    }
}
EOF

# eBGP router (plain export, AS-path length 1 each family).
cat >"$RUNDIR/bird-e.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static s4 { ipv4; route 203.0.113.0/24 blackhole; }
protocol static s6 { ipv6; route 2001:db8:a::/48 blackhole; }
protocol bgp g4 { local 10.0.0.10 as 65002; neighbor 10.0.0.1 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
protocol bgp g6 { local 2001:db8:1::2 as 65002; neighbor 2001:db8:1::1 as 65001; ipv6 { import all; export where source = RTS_STATIC; }; }
EOF
# iBGP router (prepend to equalise AS-path length; next-hop-self); distinct router-id.
cat >"$RUNDIR/bird-i.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static s4 { ipv4; route 203.0.113.0/24 blackhole; }
protocol static s6 { ipv6; route 2001:db8:a::/48 blackhole; }
protocol bgp g4 { local 10.0.1.10 as 65001; neighbor 10.0.1.1 as 65001; ipv4 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65099); accept; } reject; }; next hop self; }; }
protocol bgp g6 { local 2001:db8:2::2 as 65001; neighbor 2001:db8:2::1 as 65001; ipv6 { import all; export filter { if source = RTS_STATIC then { bgp_path.prepend(65099); accept; } reject; }; next hop self; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-e ping -c1 -W1 10.0.0.1 >/dev/null 2>&1; innns $T-e ping6 -c1 -W1 2001:db8:1::1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1; innns $T-b ping6 -c1 -W1 2001:db8:2::1 >/dev/null 2>&1
innns $T-e bird -f -c "$RUNDIR/bird-e.conf" -s "$RUNDIR/bird-e.ctl" >"$RUNDIR/bird-e.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-i.conf" -s "$RUNDIR/bird-i.ctl" >"$RUNDIR/bird-i.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "all four sessions establish"
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 4 ] && break; sleep 0.5; done
n=$(bgp | grep -cE 'ESTABLISHED')
[ "$n" -ge 4 ] && pass "4 sessions ESTABLISHED (eBGP+iBGP, v4+v6)" || { fail "only $n/4 up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "v4: eBGP wins -> bgp/20 via the eBGP v4 peer"
ok=""; for i in $(seq 1 40); do rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp[[:space:]]+20.*10\.0\.0\.10" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "203.0.113.0/24 via 10.0.0.10 as bgp/20" || { fail "v4 wrong"; rib|grep 203|sed 's/^/  /'; }
if rib | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp-ibgp"; then fail "v4 wrongly bgp-ibgp"; else pass "v4 not bgp-ibgp"; fi

section "v6: eBGP wins -> bgp/20 via the eBGP v6 peer (independent decision)"
ok=""; for i in $(seq 1 40); do rib | grep -qiE "^2001:db8:a::/48[[:space:]]+bgp[[:space:]]+20.*2001:db8:1::2" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "2001:db8:a::/48 via 2001:db8:1::2 as bgp/20" || { fail "v6 wrong"; rib|grep -i db8:a|sed 's/^/  /'; }
if rib | grep -qiE "^2001:db8:a::/48[[:space:]]+bgp-ibgp"; then fail "v6 wrongly bgp-ibgp"; else pass "v6 not bgp-ibgp"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
