#!/usr/bin/env bash
# 281 - iBGP vs eBGP administrative distance. teraplane (AS 65001) peers with two
# routers: one in a DIFFERENT AS (eBGP) and one in the SAME AS (iBGP). eBGP routes
# must land in the RIB as source "bgp" at distance 20, iBGP routes as source
# "bgp-ibgp" at distance 200; and when both peers advertise the SAME prefix, gobgp
# best-path prefers the eBGP one, so it installs as "bgp" (20).
#
#   BIRD-ebgp 10.0.0.10 (AS 65020) --veth-- e281i 10.0.0.1  teraplane  e281j 10.0.1.1 --veth-- BIRD-ibgp 10.0.1.10 (AS 65001)
#
#   eBGP advertises: 203.0.113.0/24            + 192.0.2.0/24 (shared)
#   iBGP advertises: 198.51.100.0/24 (nh self) + 192.0.2.0/24 (shared)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e281
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-e; vlink ${T}i $T-e eth0
innns $T-e ip addr add 10.0.0.10/24 dev eth0
innns $T-e ip route add default via 10.0.0.1
nsadd $T-b; vlink ${T}j $T-b eth0
innns $T-b ip addr add 10.0.1.10/24 dev eth0
innns $T-b ip route add default via 10.0.1.1

# eBGP peer: different AS, plain export.
cat >"$RUNDIR/bird-ebgp.conf" <<EOF
router id 10.0.0.10;
protocol device { }
protocol static {
    ipv4;
    route 203.0.113.0/24 blackhole;
    route 192.0.2.0/24   blackhole;
}
protocol bgp teraplane {
    local as 65020;
    neighbor 10.0.0.1 as 65001;
    ipv4 { import all; export all; };
}
EOF

# iBGP peer: SAME AS as teraplane (65001); next-hop-self so teraplane can resolve it.
cat >"$RUNDIR/bird-ibgp.conf" <<EOF
router id 10.0.1.10;
protocol device { }
protocol static {
    ipv4;
    route 198.51.100.0/24 blackhole;
    route 192.0.2.0/24    blackhole;
}
protocol bgp teraplane {
    local as 65001;
    neighbor 10.0.1.1 as 65001;
    ipv4 { import all; export all; next hop self; };
}
EOF

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; address 10.0.0.1/24; }
    ${T}j { driver afpacket; address 10.0.1.1/24; }
}
routing {
    table main { }
    bgp {
        local-as 65001;
        router-id 10.0.0.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.0.10 { peer-as 65020; import accept-all; export accept-all; }  # eBGP
        neighbor 10.0.1.10 { peer-as 65001; import accept-all; export accept-all; }  # iBGP
    }
}
EOF

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" "$RUNDIR/state" || { fail "teraplane start"; finish; exit 1; }
innns $T-e ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-b ping -c1 -W1 10.0.1.1 >/dev/null 2>&1
innns $T-e bird -f -c "$RUNDIR/bird-ebgp.conf" -s "$RUNDIR/bird-e.ctl" >"$RUNDIR/bird-e.log" 2>&1 & _PIDS+=($!)
innns $T-b bird -f -c "$RUNDIR/bird-ibgp.conf" -s "$RUNDIR/bird-i.ctl" >"$RUNDIR/bird-i.log" 2>&1 & _PIDS+=($!)

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
# assert prefix present with a given source + distance (poll)
have_src() { # <prefix-re> <source> <dist>
	for i in $(seq 1 30); do rib | grep -qE "^$1[[:space:]]+$2[[:space:]]+$3[[:space:]]" && return 0; sleep 0.3; done
	return 1
}

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both BGP sessions ESTABLISHED" || { fail "sessions not up"; bgp | sed 's/^/  bgp: /'; sed 's/^/  ebgp: /' "$RUNDIR/bird-e.log" | tail; sed 's/^/  ibgp: /' "$RUNDIR/bird-i.log" | tail; finish; exit 1; }

section "eBGP route -> source bgp, distance 20"
have_src "203\.0\.113\.0/24" "bgp" "20" && pass "203.0.113.0/24 learned as bgp distance 20 (eBGP)" || { fail "eBGP route wrong source/distance"; rib | grep -E '203\.0\.113' | sed 's/^/  rib: /'; }

section "iBGP route -> source bgp-ibgp, distance 200"
have_src "198\.51\.100\.0/24" "bgp-ibgp" "200" && pass "198.51.100.0/24 learned as bgp-ibgp distance 200 (iBGP)" || { fail "iBGP route wrong source/distance"; rib | grep -E '198\.51\.100' | sed 's/^/  rib: /'; }

section "shared prefix -> exactly one best path, one source (no double-install)"
# Both peers advertise 192.0.2.0/24. gobgp runs best-path and hands teraplane ONE path
# per prefix, so the prefix must appear under exactly one source, never both. (Here
# the iBGP path wins on a shorter AS-path -- it is originated in-AS, length 0, vs
# the eBGP path's length 1; AS-path length is decided before the eBGP/iBGP tiebreak
# -- so it installs as bgp-ibgp/200, at that source's distance.)
have_src "192\.0\.2\.0/24" "bgp-ibgp" "200" && pass "192.0.2.0/24 installed via the iBGP best path (bgp-ibgp/200)" || { fail "shared prefix wrong source/distance"; rib | grep -E '192\.0\.2' | sed 's/^/  rib: /'; }
nshared=$(rib | grep -cE "^192\.0\.2\.0/24[[:space:]]")
[ "$nshared" = "1" ] && pass "192.0.2.0/24 installed exactly once (no double-install across sources)" || { fail "shared prefix installed $nshared times"; rib | grep -E '192\.0\.2' | sed 's/^/  rib: /'; }

section "healthy"
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy" || fail "management socket broken"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
