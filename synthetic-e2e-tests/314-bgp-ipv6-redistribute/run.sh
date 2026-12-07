#!/usr/bin/env bash
# 314 - IPv6 route redistribution. teraplane originates its own IPv6 routes into BGP:
# `redistribute connected` (its v6 interface subnets) and `redistribute static` (a
# configured v6 static). A v6 eBGP peer must RECEIVE both (via MP_REACH_NLRI, next-hop
# = teraplane's v6 address on the peer's link) and INSTALL them in its kernel v6 FIB.
# Export default-deny still applies, so both are advertised only under an export filter.
#
#   peer 2001:db8:1::2 (AS 65011, receiver) --e314i 2001:db8:1::1  teraplane  (v6 subnet 2001:db8:5::/64 on e314j)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e314
SOCK="$RUNDIR/$T.sock"
v6() { innns "$1" sysctl -qw net.ipv6.conf.eth0.disable_ipv6=0 2>/dev/null; innns "$1" ip -6 addr add "$2" dev eth0 nodad; }

section "Topology"
nsadd $T-p; vlink ${T}i $T-p eth0; v6 $T-p 2001:db8:1::2/64
innns $T-p ip -6 route add default via 2001:db8:1::1
nsadd $T-x; vlink ${T}j $T-x eth0; v6 $T-x 2001:db8:5::9/64   # a host on teraplane's advertised v6 subnet

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 2001:db8:1::1/64; }
    ${T}j { driver afpacket; address 2001:db8:5::1/64; }
}
routing {
    table main {
        route 2001:db8:a::/48 { next-hop 2001:db8:5::9; }
    }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        redistribute static;
        redistribute connected;
        # advertise the redistributed subnet + static, but NOT the peer's own link
        # subnet 2001:db8:1::/64 (advertising it back creates a circular route).
        filter announce { permit 2001:db8:5::/64; permit 2001:db8:a::/48; }
        filter accept-all { permit ::/0 orlonger; }
        neighbor 2001:db8:1::2 { peer-as 65011; import accept-all; export announce; }
    }
}
EOF

cat >"$RUNDIR/bird.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol kernel { scan time 2; ipv6 { export all; }; }   # scan 2s: retry a kernel install quickly once ND resolves
protocol bgp teraplane { local as 65011; neighbor 2001:db8:1::1 as 65001; ipv6 { import all; export none; }; }
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-p ping6 -c1 -W1 2001:db8:1::1 >/dev/null 2>&1
innns $T-p bird -f -c "$RUNDIR/bird.conf" -s "$RUNDIR/bird.ctl" >"$RUNDIR/bird.log" 2>&1 & _PIDS+=($!)
P() { innns $T-p birdc -s "$RUNDIR/bird.ctl" "$@" 2>/dev/null; }
bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
recv() { P show route "$1" 2>/dev/null | grep -qiE "${1%/*}"; }
kern() { innns $T-p ip -6 route 2>/dev/null | grep -qF "$1"; }
wait_for() { for i in $(seq 1 40); do $1 "$2" && return 0; sleep 0.25; done; return 1; }
# kernel install of a route via 2001:db8:1::1 needs the gateway ND-resolved; keep it
# fresh each poll so the kernel accepts the install (BIRD retries on its scan timer).
wait_kern() { for i in $(seq 1 60); do innns $T-p ping6 -c1 -W1 2001:db8:1::1 >/dev/null 2>&1; kern "$1" && return 0; sleep 0.25; done; return 1; }

section "session establishes"
for i in $(seq 1 60); do bgp | grep -qE "ESTABLISHED" && break; sleep 0.5; done
bgp | grep -qE "ESTABLISHED" && pass "v6 session ESTABLISHED" || { fail "no session"; sed 's/^/  bird: /' "$RUNDIR/bird.log"|tail; finish; exit 1; }

section "peer receives the redistributed CONNECTED v6 subnet"
wait_for recv "2001:db8:5::/64" && pass "peer received 2001:db8:5::/64 (redistribute connected)" || { fail "connected v6 subnet not received"; P show route|sed 's/^/  P: /'; }
P show route 2001:db8:5::/64 2>/dev/null | grep -qiE "via 2001:db8:1::1" && pass "next-hop is teraplane's v6 link address 2001:db8:1::1" || { fail "wrong v6 next-hop"; P show route 2001:db8:5::/64|sed 's/^/  P: /'; }

section "peer receives the redistributed STATIC v6 route"
wait_for recv "2001:db8:a::/48" && pass "peer received 2001:db8:a::/48 (redistribute static)" || { fail "static v6 route not received"; P show route|sed 's/^/  P: /'; }

section "peer INSTALLS the redistributed v6 routes in its kernel FIB"
wait_kern "2001:db8:5::/64" && pass "2001:db8:5::/64 installed in peer kernel v6 FIB" || fail "connected v6 subnet not installed"
wait_kern "2001:db8:a::/48" && pass "2001:db8:a::/48 installed in peer kernel v6 FIB" || fail "static v6 route not installed"

section "withdraw a redistributed route: remove the static -> peer withdraws it"
sed -i '/route 2001:db8:a::\/48/d' "$RUNDIR/teraplane.conf"
rc "$SOCK" config load "$RUNDIR/teraplane.conf" >/dev/null 2>&1
rc "$SOCK" commit -comment drop-static >/dev/null 2>&1
gone=""; for i in $(seq 1 40); do recv "2001:db8:a::/48" || { gone=1; break; }; sleep 0.25; done
[ -n "$gone" ] && pass "2001:db8:a::/48 withdrawn from peer after removing the static" || fail "static v6 route lingered after removal"
recv "2001:db8:5::/64" && pass "connected 2001:db8:5::/64 still advertised (unaffected)" || fail "connected route wrongly withdrawn"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
