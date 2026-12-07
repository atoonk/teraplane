#!/usr/bin/env bash
# 355 — EVPN-VXLAN, L2 only: BGP builds the flood list instead of the operator.
#
# Two Teraplane PEs stretch one L2 domain (VNI 5000) over a routed underlay. No
# `remote` is configured anywhere. FRR (zebra + bgpd) runs on each PE over the
# Linux Control Plane, exchanges EVPN Type-3 (IMET) routes, and zebra installs
# the remote VTEP into the FDB of the Linux twin Teraplane created -- which
# Teraplane mirrors back into a VXLAN tunnel member.
#
#   tenantA ─ a1 ┐                                             ┌ a2 ─ tenantB
#          PE1(teraplane+FRR) ─u1═u2─ P(teraplane) ─u3═u4─ PE2(teraplane+FRR)     (one /24, stretched)
#          VTEP 10.1.0.1                            VTEP 10.2.0.2
#
# THE TRAP THIS LAB IS BUILT AROUND: the dataplane learns remote MACs from
# decapsulated frames, so once a flood list exists, tenant ping works by
# flood-and-learn with no Type-2 at all. A lab that only pings proves nothing
# about EVPN. So every assertion below names its mechanism -- the flood list is
# checked BEFORE any tenant traffic exists, and it is checked as the LEARNED
# list, which is empty unless BGP put something in it.
#
# Each router runs teraplane + FRR in its OWN netns: co-located zebras would fight
# over one kernel FDB, and both PEs' twins are named for the same VNI.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
[ -x /usr/lib/frr/bgpd ] && [ -x /usr/lib/frr/zebra ] || { echo "SKIP: FRR not installed"; exit $E2E_SKIP; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit $E2E_SKIP; }
frr_own_instance bgpd
T=e355
VNI=5000
S1="$RUNDIR/pe1.sock"; SP="$RUNDIR/p.sock"; S2="$RUNDIR/pe2.sock"
FR1=/run/frr-${T}pe1; FR2=/run/frr-${T}pe2
frr_stop() { for d in $FR1 $FR2; do for f in "$d"/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done; done; }
frr_stop; rm -rf $FR1 $FR2; mkdir -p $FR1 $FR2; chown frr:frr $FR1 $FR2

section "Topology: two PEs and a P, each in its own netns, plus two tenant hosts"
for ns in $T-pe1 $T-p $T-pe2 $T-ha $T-hb; do nsadd $ns; done
ip link add ${T}a1 netns $T-pe1 type veth peer name eth0 netns $T-ha
ip link add ${T}a2 netns $T-pe2 type veth peer name eth0 netns $T-hb
ip link add ${T}u1 netns $T-pe1 type veth peer name ${T}u2 netns $T-p
ip link add ${T}u3 netns $T-p   type veth peer name ${T}u4 netns $T-pe2
for spec in "$T-pe1 ${T}a1" "$T-pe1 ${T}u1" "$T-p ${T}u2" "$T-p ${T}u3" \
            "$T-pe2 ${T}u4" "$T-pe2 ${T}a2" "$T-ha eth0" "$T-hb eth0"; do
    set -- $spec
    innns "$1" ip link set "$2" up
    innns "$1" ethtool -K "$2" tx off rx off >/dev/null 2>&1
done
# One stretched tenant subnet. No gateway: this is pure L2 across the fabric.
innns $T-ha ip addr add 198.51.100.10/24 dev eth0
innns $T-hb ip addr add 198.51.100.20/24 dev eth0

# start_teraplane twin for a netns (same polling, log and pid bookkeeping)
start_teraplane_ns() {
    local ns="$1" conf="$2" sock="$3"
    LASTLOG="${sock}.log"
    innns "$ns" "$TERAPLANE" -config "$conf" -socket "$sock" -state-dir "" -log-level info >"$LASTLOG" 2>&1 &
    _PIDS+=($!)
    for i in $(seq 1 60); do [ -S "$sock" ] && return 0; sleep 0.1; done
    echo "FATAL: teraplane ($ns) not up; log:"; sed 's/^/    /' "$LASTLOG"; return 1
}

# The PEs carry NO `remote`: the whole point is that BGP supplies it. The VTEP
# sits on the core interface, which is linux-cp, so FRR has an address to source
# the session from -- Teraplane's own addresses do not otherwise exist in Linux.
mkpe() { # <hostname> <access-if> <core-if> <core-addr/len> <far-vtep> <core-nexthop>
    cat <<EOF
system { hostname $1; }
interfaces {
    $2 { driver afpacket; bridge-domain tenant; }
    $3 { driver afpacket; address $4; linux-cp on; }
}
bridge-domains {
    tenant {
        vxlan { vni $VNI; local ${4%%/*}; evpn; }
    }
}
routing { table main { route $5/32 { next-hop $6; } } }
EOF
}
mkpe ${T}-pe1 ${T}a1 ${T}u1 10.1.0.1/30 10.2.0.2 10.1.0.2 >"$RUNDIR/pe1.conf"
mkpe ${T}-pe2 ${T}a2 ${T}u4 10.2.0.2/30 10.1.0.1 10.2.0.1 >"$RUNDIR/pe2.conf"
cat >"$RUNDIR/p.conf" <<EOF
system { hostname ${T}-p; }
interfaces {
    ${T}u2 { driver afpacket; address 10.1.0.2/30; }
    ${T}u3 { driver afpacket; address 10.2.0.1/30; }
}
routing { table main { } }
EOF
start_teraplane_ns $T-pe1 "$RUNDIR/pe1.conf" "$S1" || { fail "teraplane PE1"; finish; exit 1; }
start_teraplane_ns $T-p   "$RUNDIR/p.conf"   "$SP" || { fail "teraplane P"; finish; exit 1; }
start_teraplane_ns $T-pe2 "$RUNDIR/pe2.conf" "$S2" || { fail "teraplane PE2"; finish; exit 1; }

section "Teraplane builds the Linux twin each PE's zebra will own"
BR=br$VNI; VX=vx$VNI; BDL=bdl$VNI
for spec in "$T-pe1 PE1" "$T-pe2 PE2"; do
    set -- $spec
    ok=""; for i in $(seq 1 60); do innns "$1" ip link show $VX >/dev/null 2>&1 && { ok=1; break; }; sleep 0.1; done
    if [ -z "$ok" ]; then fail "$2: the twin never appeared"; innns "$1" ip -br link 2>/dev/null | sed 's/^/  /'; continue; fi
    miss=""
    for d in $BR $VX $BDL; do innns "$1" ip link show $d >/dev/null 2>&1 || miss="$miss $d"; done
    [ -z "$miss" ] && pass "$2: $BR + $VX + $BDL exist" || fail "$2: missing$miss"
    # Enslaved and carrying the VNI, or zebra will not see an L2 VNI at all.
    innns "$1" ip -d link show $VX 2>/dev/null | grep -qE "vxlan id $VNI\b" \
        && pass "$2: $VX carries VNI $VNI" || { fail "$2: $VX is not a VNI-$VNI device"; innns "$1" ip -d link show $VX | sed 's/^/  /'; }
    innns "$1" ip -d link show $VX 2>/dev/null | grep -q "master $BR" \
        && pass "$2: $VX is a port of $BR" || fail "$2: $VX is not enslaved to $BR"
done

section "FRR (zebra + bgpd) starts on each PE's linux-cp TAP"
frr_start() { # <ns> <dir> <router-id/vtep> <peer>
    local ns="$1" d="$2" rid="$3" peer="$4"
    cat >"$d/zebra.conf" <<EOF
log file $d/zebra.log
EOF
    cat >"$d/bgpd.conf" <<EOF
log file $d/bgpd.log
router bgp 65000
 bgp router-id $rid
 neighbor $peer remote-as 65000
 neighbor $peer update-source $rid
 address-family l2vpn evpn
  neighbor $peer activate
  advertise-all-vni
 exit-address-family
!
EOF
    chown frr:frr "$d"/*.conf
    innns "$ns" /usr/lib/frr/zebra -d -f "$d/zebra.conf" -i "$d/zebra.pid" -z "$d/zserv.api" --vty_socket "$d" -A 127.0.0.1 2>"$d/zebra.err"
    sleep 0.5
    innns "$ns" /usr/lib/frr/bgpd -d -f "$d/bgpd.conf" -i "$d/bgpd.pid" -z "$d/zserv.api" --vty_socket "$d" -A 127.0.0.1 2>"$d/bgpd.err"
}
# The BGP session rides the fabric like any other traffic: FRR's packets leave
# through the TAP, Teraplane routes them to the far VTEP over the underlay. That
# needs a kernel route in the router netns as well as the one in Teraplane's RIB
# -- the kernel is what FRR consults when choosing how to reach its peer.
innns $T-pe1 ip route add 10.2.0.2/32 via 10.1.0.2 dev lcp-${T}u1
innns $T-pe2 ip route add 10.1.0.1/32 via 10.2.0.1 dev lcp-${T}u4
frr_start $T-pe1 $FR1 10.1.0.1 10.2.0.2
frr_start $T-pe2 $FR2 10.2.0.2 10.1.0.1
sleep 1
ok=1; for d in $FR1 $FR2; do [ -f $d/zebra.pid ] && [ -f $d/bgpd.pid ] || ok=""; done
[ -n "$ok" ] && pass "FRR zebra + bgpd running on both PEs" \
    || { fail "FRR did not start"; cat $FR1/*.err $FR2/*.err 2>/dev/null | sed 's/^/  /'; frr_stop; finish; exit 1; }

section "the underlay reaches the far VTEP (assert this BEFORE blaming EVPN)"
# Received-but-not-installed is the failure mode a spike found: with no route to
# the peer's VTEP the routes arrive, are counted, and are silently not used.
expect_eventually "PE1 can reach PE2's VTEP through the fabric" 30 \
    innns $T-pe1 ping -c1 -W1 -I 10.1.0.1 10.2.0.2

section "the EVPN session comes up and zebra sees the VNI"
vty1() { vtysh --vty_socket $FR1 -c "$1" 2>/dev/null; }
vty2() { vtysh --vty_socket $FR2 -c "$1" 2>/dev/null; }
ok=""; for i in $(seq 1 120); do vty1 "show bgp l2vpn evpn summary" | grep -qE "10\.2\.0\.2" && \
    ! vty1 "show bgp l2vpn evpn summary" | grep -qE "10\.2\.0\.2.*(Active|Connect|Idle)" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "BGP L2VPN EVPN session Established" || { fail "EVPN session not up"; vty1 "show bgp l2vpn evpn summary" | sed 's/^/  /'; }
# zebra must recognise Teraplane's twin as an L2 VNI, or nothing is advertised.
ok=""; for i in $(seq 1 60); do vty1 "show evpn vni" | grep -qE "^$VNI\s" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "zebra recognised the twin as L2 VNI $VNI" || { fail "zebra does not see VNI $VNI"; vty1 "show evpn vni" | sed 's/^/  /'; }

section "Type-3 IMET builds the flood list -- BEFORE any tenant traffic exists"
learned() { rc "$1" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E "^\s+evpn:"; }
# `show bridge-domains` reports the CONFIGURED remotes and the LEARNED ones separately.
# There is no configured remote in either config, so anything on the evpn line
# can only have come from a received route.
ok=""; for i in $(seq 1 120); do learned "$S1" | grep -q "10.2.0.2" && learned "$S2" | grep -q "10.1.0.1" && { ok=1; break; }; sleep 0.5; done
if [ -n "$ok" ]; then
    pass "each PE learned the other's VTEP from Type-3 (no remote is configured anywhere)"
else
    fail "the flood list was not learned"
    info "PE1: $(learned "$S1")"; info "PE2: $(learned "$S2")"
    innns $T-pe1 bridge fdb show dev $VX 2>/dev/null | sed 's/^/  pe1-fdb /'
    vty1 "show bgp l2vpn evpn route type multicast" | sed 's/^/  /'
fi
# And it must NOT have come from the config: the configured list stays empty.
rc "$S1" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -qE "remotes -" \
    && pass "PE1's CONFIGURED remote list is still empty (this is EVPN, not config)" \
    || { fail "PE1 has a configured remote; the learned list proves nothing"; rc "$S1" show bridge-domains | sed 's/^/  /'; }
# The mechanism, straight from the source: a `self permanent` FDB row with the
# all-zero MAC is a Type-3 IMET and nothing else.
innns $T-pe1 bridge fdb show dev $VX 2>/dev/null | grep -qE "^00:00:00:00:00:00 dst 10\.2\.0\.2 self" \
    && pass "zebra installed the IMET as an all-zero-MAC self-flagged FDB row on $VX" \
    || { fail "no IMET row in PE1's twin FDB"; innns $T-pe1 bridge fdb show dev $VX | sed 's/^/  /'; }

section "tenant L2 crosses the fabric, and the wire says VXLAN"
expect_eventually "tenantA -> tenantB across the stretched domain" 30 \
    innns $T-ha ping -c1 -W1 198.51.100.20
expect_eventually "tenantB -> tenantA (return path)" 20 \
    innns $T-hb ping -c1 -W1 198.51.100.10
CAP="$RUNDIR/u.pcap"; capture $T-p ${T}u2 "udp port 4789" "$CAP"
innns $T-ha ping -c3 -W1 198.51.100.20 >/dev/null 2>&1
stop_capture
pcap_has "the underlay carries UDP/4789 between the two VTEPs" "$CAP" \
    "10\.[12]\.0\.[12]\.[0-9]+ > 10\.[12]\.0\.[12]\.4789"
pcap_has "encapsulated with VNI $VNI" "$CAP" "vni $VNI"

section "Type-2 programs remote stations -- as routes, not as flood-and-learn"
# The distinction this whole section exists for: the dataplane learns a remote
# MAC off the first decapsulated frame, so after the pings above BOTH PEs would
# have the far station in their MAC table with or without EVPN. What proves the
# route did it is the SOURCE: `show bridge-domains` reports an EVPN station as
# `evpn <vtep>` and a learned one as `dynamic`.
macs() { rc "$1" show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
HB_MAC=$(innns $T-hb cat /sys/class/net/eth0/address)
HA_MAC=$(innns $T-ha cat /sys/class/net/eth0/address)
ok=""; for i in $(seq 1 120); do macs "$S1" | grep -qiE "$HB_MAC\s+\S+\s+evpn 10\.2\.0\.2" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "PE1 holds tenantB's MAC as an EVPN station behind 10.2.0.2" \
    || { fail "tenantB's MAC is not EVPN-sourced on PE1"; macs "$S1" | sed 's/^/  /'; \
         innns $T-pe1 bridge fdb show dev $VX | sed 's/^/  pe1-fdb /'; }
ok=""; for i in $(seq 1 60); do macs "$S2" | grep -qiE "$HA_MAC\s+\S+\s+evpn 10\.1\.0\.1" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "PE2 holds tenantA's MAC as an EVPN station behind 10.1.0.1" \
    || { fail "tenantA's MAC is not EVPN-sourced on PE2"; macs "$S2" | sed 's/^/  /'; }
section "withdrawal: the flood list goes away with the route"
# Shut the session from PE2's side. PE1 must drop the tunnel it only ever had
# because of a route -- and lose the L2 domain with it.
vty2 "configure terminal
router bgp 65000
 neighbor 10.1.0.1 shutdown" >/dev/null
ok=""; for i in $(seq 1 120); do learned "$S1" | grep -q "10.2.0.2" || { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "PE1 withdrew the learned VTEP when the session went down" \
    || { fail "the learned VTEP survived the withdrawal"; info "PE1: $(learned "$S1")"; }
macs "$S1" | grep -qiE "$HB_MAC\s+\S+\s+evpn" \
    && { fail "the EVPN station outlived its route"; macs "$S1" | sed 's/^/  /'; } \
    || pass "the remote station went with it (the tunnel it pointed at is gone)"
# Connectivity has to actually break. A flood list that is gone from `show` but
# still programmed would pass the assertion above and forward anyway.
expect_eventually "the stretched domain is broken with no flood list" 30 \
    bash -c "! ip netns exec $T-ha ping -c1 -W1 198.51.100.20 >/dev/null 2>&1"

section "re-advertisement recovers it"
vty2 "configure terminal
router bgp 65000
 no neighbor 10.1.0.1 shutdown" >/dev/null
ok=""; for i in $(seq 1 120); do learned "$S1" | grep -q "10.2.0.2" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the VTEP came back when the route was re-advertised" \
    || { fail "the flood list did not recover"; info "PE1: $(learned "$S1")"; }
expect_eventually "tenant traffic flows again" 40 innns $T-ha ping -c1 -W1 198.51.100.20

section "the evpn knob works on a LIVE router, not only at boot"
# This shipped broken: `evpn` diffed as a live vxlan change, but the Linux twin
# is built only during an LCP rebuild, which only a port restart reaches. So
# `evpn on` built nothing and `evpn off` left bgpd advertising a VNI the
# operator had just disabled -- and every lab passed, because every lab started
# with evpn already in the config.
# Turning evpn off means becoming an ORDINARY static-remote domain: a vxlan
# block with neither `remote` nor `evpn` has no way to gain a member and is
# refused at load, which is its own (correct) behaviour.
#
# Both files are written from a PRISTINE copy taken before any commit: a commit
# rewrites the daemon's own -config file with the new active config, so
# reloading "$RUNDIR/pe1.conf" after the off-commit would load the off state
# and report "No changes" -- the twin would never be rebuilt and the product
# would look broken when only the test was.
cp "$RUNDIR/pe1.conf" "$RUNDIR/pe1-evpn.conf"
sed 's/ evpn;/ remote 10.2.0.2;/' "$RUNDIR/pe1-evpn.conf" >"$RUNDIR/pe1-noevpn.conf"
rc "$S1" config load "$RUNDIR/pe1-noevpn.conf" >"$RUNDIR/off.log" 2>&1
rc "$S1" commit >>"$RUNDIR/off.log" 2>&1
if grep -qiE "commit complete|committed|generation" "$RUNDIR/off.log"; then
    pass "commit of \`evpn off\` succeeded"
else
    fail "commit of \`evpn off\` failed"; sed 's/^/  /' "$RUNDIR/off.log" | head -6
fi
# The twin must be GONE: while it exists, zebra keeps advertising the VNI.
ok=""; for i in $(seq 1 60); do innns $T-pe1 ip link show $VX >/dev/null 2>&1 || { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the twin was torn down by the live commit (zebra stops advertising)" \
    || { fail "the twin survived \`evpn off\`: this router still advertises a disabled VNI"; \
         innns $T-pe1 ip -br link | sed 's/^/  /'; }
# And the learned members go with it: the domain now has ONE member, and it is
# there because the operator typed it, not because BGP said so.
[ -z "$(learned "$S1")" ] \
    && pass "the learned flood list went with the flag" \
    || { fail "a learned VTEP outlived \`evpn off\`"; info "PE1: $(learned "$S1")"; }

# Now back on, live. This is the direction that silently did nothing.
rc "$S1" config load "$RUNDIR/pe1-evpn.conf" >"$RUNDIR/on.log" 2>&1
rc "$S1" commit >>"$RUNDIR/on.log" 2>&1
ok=""; for i in $(seq 1 60); do innns $T-pe1 ip link show $VX >/dev/null 2>&1 && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the twin was rebuilt by a live \`evpn on\` commit" \
    || { fail "\`evpn on\` on a live router built no twin"; sed 's/^/  /' "$RUNDIR/on.log" | head -6; \
         innns $T-pe1 ip -br link | sed 's/^/  /'; }
# The devices must be OURS, marked, so a later teardown will not touch a
# foreign interface of the same name.
innns $T-pe1 ip -d link show $VX 2>/dev/null | grep -q "alias teraplane-evpn:tenant" \
    && pass "the rebuilt twin carries its ownership marker" \
    || { fail "the twin has no ownership marker"; innns $T-pe1 ip -d link show $VX | sed 's/^/  /'; }
# And EVPN must actually work again end to end -- the whole point.
# Specifically the LEARNED line: the off-config carried 10.2.0.2 as a STATIC
# remote, so grepping the whole output would match that and pass instantly.
expect_eventually "the flood list is RELEARNED from BGP after the live toggle" 90 \
    bash -c "$TERACTL -socket $S1 show bridge-domains 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | grep -E '^\s+evpn:' | grep -q 10.2.0.2"
expect_eventually "tenant traffic flows again after the live toggle" 60 \
    innns $T-ha ping -c1 -W1 198.51.100.20

section "healthy"
for spec in "$S1 PE1" "$SP P" "$S2 PE2"; do
    set -- $spec
    if rc "$1" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "$2: panics nonzero"; else pass "$2: panics counter is zero"; fi
done
frr_stop; rm -rf $FR1 $FR2
finish
