#!/usr/bin/env bash
# 308 - EXPORT-side VRF isolation. Table A has three peers, each announcing 10 unique
# prefixes (30 total in VRF A). Table B has two peers: B1 announces a single prefix,
# and B2's teraplane-side export policy is "announce everything" (accept-all). The point
# of the test: "everything" must mean everything IN TABLE B only -- B2 must receive
# B1's one prefix and NOTHING from VRF A. gobgp keeps a single global Loc-RIB with no
# VRF tag, so a naive export would leak all 30 VRF-A prefixes to B2. This checks it
# does not.
#
#   VRF A: A1 10.0.1.10 (AS 65011, 10.11.0-9.0/24)  --e308i[A] 10.0.1.1  teraplane
#          A2 10.0.2.10 (AS 65012, 10.12.0-9.0/24)  --e308j[A] 10.0.2.1
#          A3 10.0.3.10 (AS 65013, 10.13.0-9.0/24)  --e308k[A] 10.0.3.1
#   VRF B: B1 10.0.4.10 (AS 65021, 203.0.113.0/24)  --e308l[B] 10.0.4.1
#          B2 10.0.5.10 (AS 65022, export accept-all to it) --e308m[B] 10.0.5.1
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e308
SOCK="$RUNDIR/$T.sock"

section "Topology: 3 peers in VRF A (10 prefixes each), 2 peers in VRF B"
declare -A GW=( [a1]=10.0.1 [a2]=10.0.2 [a3]=10.0.3 [b1]=10.0.4 [b2]=10.0.5 )
ifn=( i j k l m ); idx=0
for p in a1 a2 a3 b1 b2; do
	dev="${T}${ifn[$idx]}"; idx=$((idx+1))
	nsadd $T-$p; vlink "$dev" $T-$p eth0
	innns $T-$p ip addr add ${GW[$p]}.10/24 dev eth0
	innns $T-$p ip route add default via ${GW[$p]}.1
done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}i { driver afpacket; table A; address 10.0.1.1/24; }
    ${T}j { driver afpacket; table A; address 10.0.2.1/24; }
    ${T}k { driver afpacket; table A; address 10.0.3.1/24; }
    ${T}l { driver afpacket; table B; address 10.0.4.1/24; }
    ${T}m { driver afpacket; table B; address 10.0.5.1/24; }
}
routing {
    table main { } table A { } table B { }
    bgp {
        local-as 65001; router-id 10.0.1.1;
        filter accept-all { permit 0.0.0.0/0 orlonger; }
        neighbor 10.0.1.10 { peer-as 65011; table A; import accept-all; }
        neighbor 10.0.2.10 { peer-as 65012; table A; import accept-all; }
        neighbor 10.0.3.10 { peer-as 65013; table A; import accept-all; }
        neighbor 10.0.4.10 { peer-as 65021; table B; import accept-all; }
        neighbor 10.0.5.10 { peer-as 65022; table B; import accept-all; export accept-all; }
    }
}
EOF

# BIRD that announces a list of prefixes (or just receives if the list is empty).
mkbird() { # <file> <routerid> <localas> <peer-gw> <prefix...>
	local f="$1" rid="$2" as="$3" gw="$4"; shift 4
	{
		echo "router id $rid;"
		echo "protocol device { }"
		if [ "$#" -gt 0 ]; then
			echo "protocol static {"
			echo "    ipv4;"
			for pfx in "$@"; do echo "    route $pfx blackhole;"; done
			echo "}"
			echo "protocol bgp teraplane { local as $as; neighbor $gw as 65001; ipv4 { import all; export where source = RTS_STATIC; }; }"
		else
			echo "protocol bgp teraplane { local as $as; neighbor $gw as 65001; ipv4 { import all; export none; }; }"
		fi
	} >"$f"
}
ten() { local b="$1"; for n in $(seq 0 9); do echo "$b.$n.0/24"; done; }
mkbird "$RUNDIR/bird-a1.conf" 10.0.1.10 65011 10.0.1.1 $(ten 10.11)
mkbird "$RUNDIR/bird-a2.conf" 10.0.2.10 65012 10.0.2.1 $(ten 10.12)
mkbird "$RUNDIR/bird-a3.conf" 10.0.3.10 65013 10.0.3.1 $(ten 10.13)
mkbird "$RUNDIR/bird-b1.conf" 10.0.4.10 65021 10.0.4.1 203.0.113.0/24
mkbird "$RUNDIR/bird-b2.conf" 10.0.5.10 65022 10.0.5.1     # B2 only receives

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for p in a1 a2 a3 b1 b2; do innns $T-$p ping -c1 -W1 ${GW[$p]}.1 >/dev/null 2>&1; done
for p in a1 a2 a3 b1 b2; do innns $T-$p bird -f -c "$RUNDIR/bird-$p.conf" -s "$RUNDIR/bird-$p.ctl" >"$RUNDIR/bird-$p.log" 2>&1 & _PIDS+=($!); done
B2() { innns $T-b2 birdc -s "$RUNDIR/bird-b2.ctl" "$@" 2>/dev/null; }

bgp() { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ribA() { rc "$SOCK" show rib -table A 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ribB() { rc "$SOCK" show rib -table B 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

section "all five sessions establish"
for i in $(seq 1 90); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 5 ] && break; sleep 0.5; done
n=$(bgp | grep -cE 'ESTABLISHED')
[ "$n" -ge 5 ] && pass "5 sessions ESTABLISHED" || { fail "only $n/5 up"; bgp|sed 's/^/  /'; finish; exit 1; }
sleep 2

section "the tables learned the right prefixes"
na=$(ribA | grep -cE "^10\.1[123]\.[0-9]+\.0/24[[:space:]]+bgp")
[ "$na" = "30" ] && pass "VRF A has all 30 prefixes" || { fail "VRF A has $na/30"; }
nb=$(ribB | grep -cE "^203\.0\.113\.0/24[[:space:]]+bgp")
[ "$nb" = "1" ] && pass "VRF B has its 1 prefix" || { fail "VRF B has $nb (expected 1)"; ribB|grep bgp|sed 's/^/  /'; }
if ribB | grep -qE "^10\.1[123]\."; then fail "VRF A prefixes leaked into VRF B's RIB"; else pass "no VRF A prefixes in VRF B's RIB"; fi

section "EXPORT ISOLATION: B2 receives ONLY VRF-B routes (B1's prefix), nothing from VRF A"
# wait for advertisement to converge
for i in $(seq 1 40); do B2 show route 2>/dev/null | grep -qE "203\.0\.113\.0/24" && break; sleep 0.25; done
recv="$(B2 show route 2>/dev/null)"
got_b=$(echo "$recv" | grep -cE "203\.0\.113\.0/24")
leaked=$(echo "$recv" | grep -cE "10\.1[123]\.[0-9]+\.0/24")
[ "$got_b" -ge 1 ] && pass "B2 received the VRF-B prefix 203.0.113.0/24" || { fail "B2 did not receive the VRF-B route"; echo "$recv"|sed 's/^/  B2: /'; }
[ "$leaked" = "0" ] && pass "B2 received ZERO VRF-A prefixes (export VRF-isolated)" \
	|| { fail "LEAK: B2 received $leaked VRF-A prefixes from the other VRF"; echo "$recv"|grep -E "10\.1[123]\."|head|sed 's/^/  leaked: /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
finish
