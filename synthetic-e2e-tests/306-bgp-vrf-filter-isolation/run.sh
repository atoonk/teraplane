#!/usr/bin/env bash
# 306 - per-neighbor import policy is isolated per VRF. The SAME prefix is advertised
# by a peer in red and a peer in blue, but red's import filter REJECTS it while blue's
# ACCEPTS it. Because gobgp applies import policy per-neighbor before the global RIB,
# red's rejection must not remove blue's copy (they are distinct paths). Result: blue
# installs the prefix, red does not -- a filter mistake in one VRF cannot leak or
# suppress a route in another.
#
#   peer-red  10.0.0.10 (AS 65010, adv 203.0.113.0/24) --e303i[red]  10.0.0.1 teraplane  (import: deny)
#   peer-blue 10.1.0.10 (AS 65020, adv 203.0.113.0/24) --e303k[blue] 10.1.0.1        (import: accept)
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e306
SOCK="$RUNDIR/$T.sock"

section "Topology"
nsadd $T-pr; vlink ${T}i $T-pr eth0
innns $T-pr ip addr add 10.0.0.10/24 dev eth0
innns $T-pr ip route add default via 10.0.0.1
nsadd $T-pb; vlink ${T}k $T-pb eth0
innns $T-pb ip addr add 10.1.0.10/24 dev eth0
innns $T-pb ip route add default via 10.1.0.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table red;  address 10.0.0.1/24; }
    ${T}k { driver afpacket; table blue; address 10.1.0.1/24; }
}
routing {
    table main { } table red { } table blue { }
    bgp {
        local-as 65001; router-id 10.0.0.1;
        filter accept-all  { permit 0.0.0.0/0 orlonger; }
        filter only-ten    { permit 10.0.0.0/8 orlonger; }   # does NOT permit 203.0.113.0/24
        neighbor 10.0.0.10 { peer-as 65010; table red;  import only-ten; }    # red rejects the prefix
        neighbor 10.1.0.10 { peer-as 65020; table blue; import accept-all; }  # blue accepts it
    }
}
EOF

birdconf() { # <file> <routerid> <localas> <peer-gw>
	cat >"$1" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol bgp teraplane { local as $3; neighbor $4 as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
}
birdconf "$RUNDIR/bird-red.conf"  10.0.0.10 65010 10.0.0.1
birdconf "$RUNDIR/bird-blue.conf" 10.1.0.10 65020 10.1.0.1

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
innns $T-pr ping -c1 -W1 10.0.0.1 >/dev/null 2>&1
innns $T-pb ping -c1 -W1 10.1.0.1 >/dev/null 2>&1
innns $T-pr bird -f -c "$RUNDIR/bird-red.conf"  -s "$RUNDIR/bird-r.ctl" >"$RUNDIR/bird-r.log" 2>&1 & _PIDS+=($!)
innns $T-pb bird -f -c "$RUNDIR/bird-blue.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
red()  { rc "$SOCK" show rib -table red  2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
blue() { rc "$SOCK" show rib -table blue 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "both sessions establish"
for i in $(seq 1 60); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && break; sleep 0.5; done
[ "$(bgp | grep -cE 'ESTABLISHED')" -ge 2 ] && pass "both sessions ESTABLISHED" || { fail "sessions not up"; finish; exit 1; }
sleep 1.5

section "blue accepts the prefix; red rejects it (per-neighbor policy is VRF-isolated)"
ok=""; for i in $(seq 1 40); do blue | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "blue installed 203.0.113.0/24 (its filter permits it)" || { fail "blue missing the prefix"; blue|sed 's/^/  /'; }
if red | grep -qE "^203\.0\.113\.0/24[[:space:]]+bgp"; then fail "red installed the prefix despite its deny filter"; else pass "red did NOT install it (its filter rejects it)"; fi

section "red's rejection did not suppress blue's copy"
n=$(blue | grep -cE "^203\.0\.113\.0/24[[:space:]]+bgp"); [ "$n" = "1" ] && pass "blue still has exactly one copy" || { fail "blue has $n copies"; blue|grep 203|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
