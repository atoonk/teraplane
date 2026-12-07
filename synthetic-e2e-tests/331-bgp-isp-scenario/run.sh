#!/usr/bin/env bash
# 331 - a full ISP edge scenario, the kind of policy a real transit/peering router
# runs. It exercises, on ONE teraplane, everything an operator relies on: customer
# prefix filtering, private-AS stripping, per-class local-pref, no-transit-to-peers,
# default-only to the customer, and iBGP propagation. The whole point is to prove
# that EVERY neighbor sees EXACTLY the routes it should -- not one prefix too few,
# not one too many -- and that we never leak.
#
#   AS 1103 (us -- a real, public ASN). Router R1 = teraplane; R2 = a second router in
#   our AS (iBGP).
#
#   customer  10.0.0.2  AS 65099 (PRIVATE), eBGP   -- announces 22.22.22.0/24 (+ junk)
#   Level3    10.0.1.2  AS 65003,           eBGP   -- transit upstream
#   NTT       10.0.2.2  AS 65002,           eBGP   -- transit upstream
#   IX 10.0.3.0/24 (shared LAN), four peers, eBGP:
#       ix1 10.0.3.11 AS 65011      ix2 10.0.3.12 AS 65012
#       ix3 10.0.3.13 AS 65013      ix4 10.0.3.14 AS 200004 (a 32-bit / 4-octet ASN)
#   R2 (iBGP) 10.0.4.2 AS 1103
#
# Policy:
#   - From the customer accept ONLY 22.22.22.0/24 (exact) -- reject their other
#     announcements, INCLUDING a more-specific of the accepted prefix.
#   - Announce the customer route to every upstream/peer, with the customer's
#     private AS REMOVED (remove-private-as all) -- the DFZ never sees AS 65099,
#     and the path is just our own AS 1103. But over iBGP (to R2) the private AS
#     is preserved. (A live change later flips Level3 to `replace` to show the
#     path-length-preserving variant.)
#   - Prefer IX paths (local-pref 200) over transit (100) for an overlapping prefix.
#   - To the customer announce ONLY a default route.
#   - Never provide transit between peers/upstreams (they get the customer route only).
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed (apt install bird2)"; exit 0; }
T=e331
SOCK="$RUNDIR/$T.sock"
BR="br${T}x"          # the IX shared-LAN bridge

section "Topology: customer + 2 transit + a 4-peer IX + an iBGP router"
# point-to-point links (customer, Level3, NTT, iBGP R2)
nsadd $T-cu; vlink ${T}c  $T-cu eth0; innns $T-cu ip addr add 10.0.0.2/30 dev eth0; innns $T-cu ip route add default via 10.0.0.1
nsadd $T-l3; vlink ${T}l  $T-l3 eth0; innns $T-l3 ip addr add 10.0.1.2/30 dev eth0; innns $T-l3 ip route add default via 10.0.1.1
nsadd $T-nt; vlink ${T}n  $T-nt eth0; innns $T-nt ip addr add 10.0.2.2/30 dev eth0; innns $T-nt ip route add default via 10.0.2.1
nsadd $T-r2; vlink ${T}i  $T-r2 eth0; innns $T-r2 ip addr add 10.0.4.2/30 dev eth0; innns $T-r2 ip route add default via 10.0.4.1

# IX shared segment: a bridge with teraplane's IX veth + one veth per IX peer.
ip link del "$BR" 2>/dev/null; ip link add "$BR" type bridge; ip link set "$BR" up; _LINK+=("$BR")
# teraplane's IX interface: teraplane binds ${T}x (afpacket); its peer end is bridged.
ip link add ${T}x type veth peer name ${T}x-br; ip link set ${T}x up; ip link set ${T}x-br master "$BR" up
ethtool -K ${T}x tx off rx off >/dev/null 2>&1; ethtool -K ${T}x-br tx off rx off >/dev/null 2>&1; _LINK+=("${T}x")
for i in 1 2 3 4; do
	nsadd $T-x$i
	ip link add ${T}p$i type veth peer name eth0 netns $T-x$i
	ip link set ${T}p$i master "$BR" up; ethtool -K ${T}p$i tx off rx off >/dev/null 2>&1; _LINK+=("${T}p$i")
	innns $T-x$i ip link set eth0 up; innns $T-x$i ethtool -K eth0 tx off rx off >/dev/null 2>&1
	innns $T-x$i ip addr add 10.0.3.1$i/24 dev eth0
	innns $T-x$i ip route add default via 10.0.3.1
done

section "teraplane ISP edge config"
cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}c { driver afpacket; address 10.0.0.1/30; }
    ${T}l { driver afpacket; address 10.0.1.1/30; }
    ${T}n { driver afpacket; address 10.0.2.1/30; }
    ${T}x { driver afpacket; address 10.0.3.1/24; }
    ${T}i { driver afpacket; address 10.0.4.1/30; }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 10.0.1.2; }      # default via Level3, handed to the customer
    }
    bgp {
        local-as 1103;
        router-id 10.0.0.1;
        redistribute static;                        # originate the default (export-gated per neighbor)

        filter cust-in     { permit 22.22.22.0/24; }                              # exact: ONLY this /24
        filter transit-in  { permit 0.0.0.0/0 orlonger; }                         # full table, default local-pref
        filter ix-in       { permit 0.0.0.0/0 orlonger then { local-pref 200; } } # IX preferred (cheaper)
        filter to-customer { permit 0.0.0.0/0; }                                  # exact: default route ONLY
        filter cust-out    { permit 22.22.22.0/24; }                              # advertise ONLY the customer route

        neighbor 10.0.0.2  { peer-as 65099; import cust-in;    export to-customer; }          # customer (private AS)
        neighbor 10.0.1.2  { peer-as 65003; import transit-in; export cust-out; remove-private-as all; }  # Level3
        neighbor 10.0.2.2  { peer-as 65002; import transit-in; export cust-out; remove-private-as all; }  # NTT
        neighbor 10.0.3.11 { peer-as 65011; import ix-in;      export cust-out; remove-private-as all; }  # IX ix1
        neighbor 10.0.3.12 { peer-as 65012; import ix-in;      export cust-out; remove-private-as all; }  # IX ix2
        neighbor 10.0.3.13 { peer-as 65013; import ix-in;      export cust-out; remove-private-as all; }  # IX ix3
        neighbor 10.0.3.14 { peer-as 200004; import ix-in;      export cust-out; remove-private-as all; }  # IX ix4 (32-bit ASN)
        neighbor 10.0.4.2  { peer-as 1103;  import transit-in; export cust-out; }             # iBGP R2 (NO private-AS strip)
    }
}
EOF

# --- BIRD peers -------------------------------------------------------------
ebgp() { # <ns> <router-id> <local-as> <teraplane-ip> <static-routes-block>
	cat >"$RUNDIR/bird-$1.conf" <<EOF
router id $2;
protocol device { }
protocol static { ipv4; $5 }
protocol bgp teraplane { local as $3; neighbor $4 as 1103; ipv4 { import all; export where source = RTS_STATIC; }; }
EOF
	innns "$T-$1" bird -f -c "$RUNDIR/bird-$1.conf" -s "$RUNDIR/bird-$1.ctl" >"$RUNDIR/bird-$1.log" 2>&1 & _PIDS+=($!)
}

start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for ns in cu l3 nt r2 x1 x2 x3 x4; do innns $T-$ns ping -c1 -W1 10.0.$( [ $ns = cu ] && echo 0.1 || [ $ns = l3 ] && echo 1.1 || [ $ns = nt ] && echo 2.1 || [ $ns = r2 ] && echo 4.1 || echo 3.1 ) >/dev/null 2>&1; done

# customer announces the good /24 plus three it should NOT get through us
ebgp cu 10.0.0.2 65099 10.0.0.1 "route 22.22.22.0/24 blackhole; route 33.33.33.0/24 blackhole; route 100.64.0.0/10 blackhole; route 22.22.22.128/25 blackhole;"
ebgp l3 10.0.1.2 65003 10.0.1.1 "route 88.88.88.0/24 blackhole; route 44.44.44.0/24 blackhole;"
ebgp nt 10.0.2.2 65002 10.0.2.1 "route 99.99.99.0/24 blackhole; route 44.44.44.0/24 blackhole;"
ebgp x1 10.0.3.11 65011 10.0.3.1 "route 55.55.11.0/24 blackhole; route 44.44.44.0/24 blackhole;"   # ix1 also has the overlap
ebgp x2 10.0.3.12 65012 10.0.3.1 "route 55.55.12.0/24 blackhole;"
ebgp x3 10.0.3.13 65013 10.0.3.1 "route 55.55.13.0/24 blackhole;"
ebgp x4 10.0.3.14 200004 10.0.3.1 "route 55.55.14.0/24 blackhole;"   # ix4 uses a 32-bit ASN
# iBGP R2 - just receives
cat >"$RUNDIR/bird-r2.conf" <<EOF
router id 10.0.4.2;
protocol device { }
protocol bgp teraplane { local as 1103; neighbor 10.0.4.1 as 1103; ipv4 { import all; export none; }; }
EOF
innns $T-r2 bird -f -c "$RUNDIR/bird-r2.conf" -s "$RUNDIR/bird-r2.ctl" >"$RUNDIR/bird-r2.log" 2>&1 & _PIDS+=($!)

bgp()  { rc "$SOCK" show bgp 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib()  { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
adv()  { rc "$SOCK" show bgp neighbor "$1" advertised 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
recv() { rc "$SOCK" show bgp neighbor "$1" received 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }

# check_cust_out <peer-ip> <label> <expected-next-hop> : an eBGP upstream/peer must
# be advertised EXACTLY the customer route 22.22.22.0/24, with the given next-hop
# (our eBGP next-hop-self on that peer's link) and AS-path "1103" -- our AS only,
# the customer's private AS removed (remove-private-as all) -- and NOTHING else (no
# transit leak, no default, no 65099). The crux: everyone sees exactly what they should.
check_cust_out() {
	local ip="$1" label="$2" nh="$3" a nhre
	nhre="${nh//./\\.}"
	for i in $(seq 1 40); do adv "$ip" | grep -qE "^22\.22\.22\.0/24" && break; sleep 0.25; done
	a="$(adv "$ip")"; echo "$a" | sed "s/^/  [$label] /"
	[ "$(echo "$a" | grep -cE '^[0-9]+\.')" -eq 1 ] && echo "$a" | grep -qE "^22\.22\.22\.0/24" \
		&& pass "$label advertised EXACTLY one route: 22.22.22.0/24 (no transit/IX/default leak)" \
		|| fail "$label advertised set wrong (want only 22.22.22.0/24)"
	echo "$a" | grep -qE "^22\.22\.22\.0/24[[:space:]]+${nhre}[[:space:]]+1103([[:space:]]|$)" \
		&& pass "$label: next-hop $nh + AS-path '1103' (our AS only; private AS removed)" \
		|| fail "$label: wrong next-hop/AS-path (want $nh + '1103')"
	if echo "$a" | grep -qE "65099"; then fail "$label: customer's private AS 65099 LEAKED"; else pass "$label: private AS 65099 absent"; fi
}

section "all eight BGP sessions establish"
for i in $(seq 1 80); do [ "$(bgp | grep -cE 'ESTABLISHED')" -ge 8 ] && break; sleep 0.5; done
n=$(bgp | grep -cE 'ESTABLISHED')
[ "$n" -ge 8 ] && pass "8/8 sessions ESTABLISHED (customer, L3, NTT, 4x IX, iBGP)" || { fail "only $n/8 up"; bgp|sed 's/^/  /'; finish; exit 1; }

section "customer prefix filtering: accept ONLY 22.22.22.0/24, reject the rest"
for i in $(seq 1 40); do rib | grep -qE "^22\.22\.22\.0/24[[:space:]]+bgp" && break; sleep 0.25; done
r="$(recv 10.0.0.2)"
[ "$(echo "$r" | grep -cE '^(22|33|100)\.')" -ge 4 ] && pass "received (adj-rib-in) shows all 4 of the customer's announcements" || { fail "customer adj-in incomplete"; echo "$r"|sed 's/^/  /'; }
rib | grep -qE "^22\.22\.22\.0/24[[:space:]]+bgp" && pass "22.22.22.0/24 accepted into the RIB" || { fail "good prefix not accepted"; rib|sed 's/^/  /'; }
if rib | grep -qE "^33\.33\.33\.0/24"; then fail "33.33.33.0/24 leaked into the RIB (should be filtered)"; else pass "33.33.33.0/24 rejected (not the permitted prefix)"; fi
if rib | grep -qE "^100\.64\.0\.0/10"; then fail "100.64.0.0/10 leaked into the RIB"; else pass "100.64.0.0/10 rejected"; fi
if rib | grep -qE "^22\.22\.22\.128/25"; then fail "22.22.22.128/25 accepted (exact match must reject a more-specific)"; else pass "22.22.22.128/25 rejected (exact match excludes the more-specific)"; fi

section "a 32-bit (4-octet) ASN peer works: ix4 (AS 200004) is learned with its 32-bit AS-path"
for i in $(seq 1 40); do recv 10.0.3.14 | grep -qE "^55\.55\.14\.0/24" && break; sleep 0.25; done
recv 10.0.3.14 | grep -E "^55\.55\.14\.0/24" | grep -qE "[[:space:]]200004([[:space:]]|$)" && pass "ix4's route 55.55.14.0/24 carries its 32-bit ASN 200004 in the AS-path" || { fail "32-bit peer ASN not handled"; recv 10.0.3.14|sed 's/^/  /'; }
rib | grep -qE "^55\.55\.14\.0/24[[:space:]]+bgp" && pass "the 32-bit peer's route is accepted into the RIB" || { fail "32-bit peer route not in RIB"; rib|grep -E '55\.55\.14'|sed 's/^/  /'; }

section "route preference: an overlapping prefix is taken from the IX (local-pref 200)"
for i in $(seq 1 40); do rib | grep -qE "^44\.44\.44\.0/24" && break; sleep 0.25; done
rib | grep -E "^44\.44\.44\.0/24" | grep -qE "10\.0\.3\.11" && pass "44.44.44.0/24 best path is via the IX peer 10.0.3.11 (preferred over L3/NTT)" || { fail "overlap not preferred via IX"; rib|grep -E '44\.44\.44'|sed 's/^/  /'; }

section "to the customer we advertise ONLY a default route (next-hop us)"
for i in $(seq 1 40); do adv 10.0.0.2 | grep -qE "^0\.0\.0\.0/0" && break; sleep 0.25; done
a="$(adv 10.0.0.2)"; echo "$a" | sed 's/^/  /'
[ "$(echo "$a" | grep -cE '^[0-9]+\.')" -eq 1 ] && echo "$a" | grep -qE "^0\.0\.0\.0/0" && pass "customer is advertised EXACTLY one route: the default" || fail "customer advertised set wrong (want only 0.0.0.0/0)"
echo "$a" | grep -qE "^0\.0\.0\.0/0[[:space:]]+10\.0\.0\.1([[:space:]]|$)" && pass "default's next-hop is 10.0.0.1 (us, on the customer's link)" || { fail "customer default next-hop wrong (want 10.0.0.1)"; echo "$a"|sed 's/^/  /'; }
if echo "$a" | grep -qE "^22\.22\.22\.0/24"; then fail "customer wrongly advertised their own 22.22.22.0/24 back"; else pass "customer NOT advertised 22.22.22.0/24 (no need)"; fi

section "each upstream/peer sees ONLY the customer route: correct next-hop + private AS removed"
# Level3, NTT, and all four IX peers. Each eBGP next-hop-self = our address on that
# peer's own link (10.0.1.1 / 10.0.2.1 / 10.0.3.1 for the shared IX LAN).
check_cust_out 10.0.1.2  "Level3" 10.0.1.1
check_cust_out 10.0.2.2  "NTT"    10.0.2.1
check_cust_out 10.0.3.11 "ix1"    10.0.3.1
check_cust_out 10.0.3.12 "ix2"    10.0.3.1
check_cust_out 10.0.3.13 "ix3"    10.0.3.1
check_cust_out 10.0.3.14 "ix4"    10.0.3.1
# explicit no-transit-to-peers spot-check on ix1 (must not carry any other route)
if adv 10.0.3.11 | grep -qE "^55\.55\.1[2-4]\.0/24|^88\.88|^99\.99|^44\.44|^0\.0\.0\.0/0"; then fail "ix1 wrongly advertised another peer's/upstream's/default route (transit leak)"; else pass "ix1 given NO other peers'/upstreams'/default routes (no transit to peers)"; fi

section "over iBGP (R2) the customer's private AS is PRESERVED (remove-private-as is eBGP-only)"
for i in $(seq 1 40); do adv 10.0.4.2 | grep -qE "^22\.22\.22\.0/24" && break; sleep 0.25; done
a="$(adv 10.0.4.2)"; echo "$a" | sed 's/^/  /'
echo "$a" | grep -qE "^22\.22\.22\.0/24" && pass "R2 (iBGP) receives the customer route 22.22.22.0/24" || fail "customer route not propagated over iBGP"
echo "$a" | grep -E "^22\.22\.22\.0/24" | grep -qE "65099" && pass "AS-path to R2 still contains 65099 (private AS kept inside our AS)" || { fail "private AS not preserved on iBGP"; echo "$a"|sed 's/^/  /'; }

section "on the wire: Level3's BIRD imports 22.22.22.0/24 with the private AS removed (path '1103')"
ok=""; for i in $(seq 1 40); do innns $T-l3 birdc -s "$RUNDIR/bird-l3.ctl" show route 22.22.22.0/24 all 2>/dev/null | grep -qE "BGP.as_path:[[:space:]]*1103[[:space:]]*$" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "Level3 sees 22.22.22.0/24 via AS-path '1103' on the wire (single AS, private removed)" || { fail "Level3 wire path wrong"; innns $T-l3 birdc -s "$RUNDIR/bird-l3.ctl" show route 22.22.22.0/24 all 2>/dev/null | sed 's/^/  /'; }

section "live change: switch Level3 to remove-private-as REPLACE (keep path length)"
rc "$SOCK" set routing bgp neighbor 10.0.1.2 remove-private-as replace >/dev/null 2>&1 && rc "$SOCK" commit >/dev/null 2>&1 && pass "set remove-private-as replace + commit accepted" || fail "live change rejected"
ok=""; for i in $(seq 1 40); do a="$(adv 10.0.1.2)"; echo "$a" | grep -E "^22\.22\.22\.0/24" | grep -qE "^22\.22\.22\.0/24[[:space:]]+[0-9.]+[[:space:]]+1103[[:space:]]+1103([[:space:]]|$)" && { ok=1; break; }; sleep 0.25; done
[ -n "$ok" ] && pass "AS-path to Level3 is now '1103 1103' (private AS replaced by ours, path length kept)" || { fail "remove-private-as replace did not take effect"; adv 10.0.1.2|sed 's/^/  /'; }
if adv 10.0.1.2 | grep -E "^22\.22\.22\.0/24" | grep -qE "65099"; then fail "65099 leaked to Level3 under replace"; else pass "still no private AS 65099 toward Level3 under replace"; fi

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
[ -n "$(rc "$SOCK" show interfaces 2>/dev/null)" ] && pass "management socket healthy after the whole scenario" || fail "management socket wedged"
finish
