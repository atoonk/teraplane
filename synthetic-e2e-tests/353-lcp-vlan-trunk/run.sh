#!/usr/bin/env bash
# 353 - the Linux Control Plane on a TAGGED TRUNK.
#
# One physical interface carries two routed VLANs. Each gets a Linux 802.1Q
# device stacked on the trunk's TAP, and FRR peers on those:
#
#   lcp-e353t            the trunk twin, untagged
#   |-- lcp-e353t.2131   VLAN 2131 -> table main
#   `-- lcp-e353t.2154   VLAN 2154 -> table red
#
# Before this, `linux-cp` flagged only the parent's logical interface, while
# ethernet-input rewrites InputIf to the SUBINTERFACE before any punt site looks
# at it -- so tagged ARP, ND, control multicast and for-us traffic were never
# punted and a daemon on a trunk heard nothing from its VLANs. Silently: the TAP
# was up, carrying the parent's addresses, and no counter said why the adjacency
# never formed.
#
# What this proves, in order of what would break first if the tag handling were
# wrong: the tag survives INBOUND (an adjacency cannot form otherwise), the tag
# survives OUTBOUND (captured on the wire, the direction with no other witness),
# each VLAN's routes land in ITS OWN table, traffic forwards on both, and both
# withdraw properly -- when the peer goes away and when the mirror is removed by
# commit.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-180}"
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
[ -x /usr/lib/frr/ospfd ] || { echo "SKIP: FRR not installed (apt install frr)"; exit 0; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit 0; }
frr_own_instance ospfd
command -v tcpdump >/dev/null 2>&1 || { echo "SKIP: tcpdump not installed"; exit 0; }

T=e353
SOCK="$RUNDIR/$T.sock"
TAP="lcp-${T}t"
V31="$TAP.2131"
V54="$TAP.2154"
# frr-owned runtime dir in an frr-traversable path (the scratchpad is NOT: the
# daemons drop to user frr and cannot traverse it). Same recipe as 344.
FR=/run/frr-$T
frr_stop() { for d in ospfd zebra; do [ -f $FR/$d.pid ] && kill -9 "$(cat $FR/$d.pid)" 2>/dev/null; done; }
frr_stop; rm -rf $FR; mkdir -p $FR; chown frr:frr $FR
# No EXIT trap here: common.sh installs its own, and a second one REPLACES it --
# which silently disabled the harness's cleanup and left teraplane, bird and the
# e2e lock behind for the next scenario to trip over. FRR is stopped explicitly
# at every exit path below, as 344 does.

section "Topology: one tagged trunk, two routed VLANs, a host behind each table"
# The trunk. Its peer end carries two Linux VLAN devices -- this is a veth pair
# in a namespace, so no physical interface is touched.
nsadd $T-p; vlink ${T}t $T-p eth0
innns $T-p ip link add link eth0 name eth0.2131 type vlan id 2131
innns $T-p ip link add link eth0 name eth0.2154 type vlan id 2154
innns $T-p ip addr add 198.18.131.2/24 dev eth0.2131
innns $T-p ip addr add 198.18.154.2/24 dev eth0.2154
innns $T-p ip addr add 203.0.113.5/32 dev eth0.2131   # announced by OSPF on 2131
innns $T-p ip addr add 198.51.100.5/32 dev eth0.2154  # announced by OSPF on 2154
innns $T-p ip link set eth0.2131 up
innns $T-p ip link set eth0.2154 up
innns $T-p ip addr add 198.18.99.2/24 dev eth0   # untagged, for the section-9 guard
innns $T-p ip route add 10.0.1.0/24 via 198.18.131.1
innns $T-p ip route add 10.0.2.0/24 via 198.18.154.1
ip link set ${T}t arp off 2>/dev/null

# One host per Teraplane table, so per-VLAN separation is proved by FORWARDING
# and not only by reading the RIB.
nsadd $T-h; vlink ${T}h $T-h eth0; innns $T-h ip addr add 10.0.1.2/24 dev eth0
innns $T-h ip route add default via 10.0.1.1
nsadd $T-r; vlink ${T}r $T-r eth0; innns $T-r ip addr add 10.0.2.2/24 dev eth0
innns $T-r ip route add default via 10.0.2.1

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}t {
        driver afpacket;
        address 198.18.99.1/24;
        linux-cp on;
        vlan 2131 { address 198.18.131.1/24; linux-cp on; }
        vlan 2154 { address 198.18.154.1/24; table red; linux-cp on; }
    }
    ${T}h { driver afpacket; address 10.0.1.1/24; }
    ${T}r { driver afpacket; address 10.0.2.1/24; table red; }
}
routing { table main { } table red { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }

section "1. The Linux layout: one twin, one 802.1Q device per opted-in VLAN"
for i in $(seq 1 60); do ip link show "$V31" >/dev/null 2>&1 && ip link show "$V54" >/dev/null 2>&1 && break; sleep 0.1; done
ip link show "$TAP" >/dev/null 2>&1 && pass "the trunk twin $TAP exists" || fail "$TAP was not created"
ip link show "$V31" >/dev/null 2>&1 && pass "$V31 exists" || fail "$V31 was not created"
ip link show "$V54" >/dev/null 2>&1 && pass "$V54 exists" || fail "$V54 was not created"

# Stacked on the twin, with the right VID -- not a device that merely has the name.
ip -d link show "$V31" 2>/dev/null | grep -q "vlan protocol 802.1Q id 2131" \
    && pass "$V31 is an 802.1Q device with VID 2131" || fail "$V31 is not VLAN 2131"
ip -d link show "$V54" 2>/dev/null | grep -q "vlan protocol 802.1Q id 2154" \
    && pass "$V54 is an 802.1Q device with VID 2154" || fail "$V54 is not VLAN 2154"
par=$(ip -o link show "$V31" | awk '{print $2}' | cut -d@ -f2 | tr -d ':')
[ "$par" = "$TAP" ] && pass "$V31 is stacked on $TAP" || fail "$V31 is stacked on '$par', not $TAP"

TAPMAC=$(ip -o link show "$TAP" | awk '{print $(NF-2)}')
[ "$(ip -o link show "$V31" | awk '{print $(NF-2)}')" = "$TAPMAC" ] \
    && pass "$V31 carries the trunk's MAC ($TAPMAC), as the dataplane stamps for a subinterface" \
    || fail "$V31 MAC differs from the trunk's"
ip -o addr show "$V31" | grep -q "198.18.131.1/24" \
    && pass "$V31 carries the SUBINTERFACE address, not the parent's" || fail "$V31 has no 198.18.131.1/24"
ip -o addr show "$V54" | grep -q "198.18.154.1/24" \
    && pass "$V54 carries 198.18.154.1/24" || fail "$V54 has no 198.18.154.1/24"
ip -o link show "$V31" | grep -q "state UP\|UP," && pass "$V31 is up" || fail "$V31 is not up"

section "2. FRR runs on the VLAN devices, not on the trunk"
cat >$FR/zebra.conf <<EOF
log file $FR/zebra.log
EOF
cat >$FR/ospfd.conf <<EOF
log file $FR/ospfd.log
interface $V31
 ip ospf hello-interval 1
 ip ospf dead-interval 4
!
interface $V54
 ip ospf hello-interval 1
 ip ospf dead-interval 4
!
router ospf
 ospf router-id 198.18.131.1
 network 198.18.131.0/24 area 0
 network 198.18.154.0/24 area 0
!
EOF
chown frr:frr $FR/*.conf
/usr/lib/frr/zebra -d -f $FR/zebra.conf -i $FR/zebra.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/zebra.err
sleep 1
/usr/lib/frr/ospfd -d -f $FR/ospfd.conf -i $FR/ospfd.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/ospfd.err
sleep 1
[ -f $FR/zebra.pid ] && [ -f $FR/ospfd.pid ] \
    && pass "FRR zebra + ospfd running on the VLAN devices" \
    || { fail "FRR did not start"; cat $FR/*.err 2>/dev/null | sed 's/^/  /'; frr_stop; rm -rf $FR; finish; exit 1; }

# The peers: one BIRD per VLAN, with DISTINCT router-ids. A single instance
# spanning both VLAN devices would make them one OSPF domain -- FRR would see
# one neighbour on two interfaces and compute both prefixes as ECMP across
# both, so "the route is only in its own table" could not be told from a real
# leak. Separate routers keep each prefix reachable on exactly one VLAN, and
# let section 7 take one peer away without touching the other.
peer_bird() { # <vlan-dev> <router-id> <prefix>
    local dev=$1 rid=$2 pfx=$3
    cat >"$RUNDIR/bird-$dev.conf" <<EOF
router id $rid;
protocol device { }
protocol static { ipv4; route $pfx blackhole; }
protocol ospf v2 ospf1 {
    ipv4 { import all; export filter { if net = $pfx then accept; reject; }; };
    area 0 { interface "$dev" { type broadcast; hello 1; dead 4; }; };
}
EOF
    innns $T-p bird -f -c "$RUNDIR/bird-$dev.conf" -s "$RUNDIR/bird-$dev.ctl" \
        >"$RUNDIR/bird-$dev.log" 2>&1 &
    _PIDS+=($!)
}
peer_bird eth0.2131 198.18.131.2 203.0.113.0/24
peer_bird eth0.2154 198.18.154.2 198.51.100.0/24

section "3. Tag preserved INBOUND: both adjacencies form"
# An OSPF hello arrives tagged, is punted with its 802.1Q header intact, and the
# kernel's VLAN layer hands it to the right device. If the tag were stripped --
# or if the subinterface were not flagged for punting at all -- FRR would hear
# nothing and neither adjacency could reach Full.
ok=""; for i in $(seq 1 50); do
    n=$(vtysh --vty_socket $FR -c "show ip ospf neighbor" 2>/dev/null | grep -cE "Full")
    [ "${n:-0}" -ge 2 ] && { ok=1; break; }; sleep 0.5
done
[ -n "$ok" ] && pass "both OSPF adjacencies are Full (tagged hellos reached FRR on both VLANs)" \
    || { fail "adjacencies did not form on both VLANs"; vtysh --vty_socket $FR -c "show ip ospf neighbor" 2>/dev/null | sed 's/^/  /'; }

section "4. Tag preserved OUTBOUND: captured on the wire"
# Captured in the PEER namespace, so every frame seen arrived FROM the router.
# Filtering on the router's own source address separates its injected hellos
# from the peer's own. This is the direction with no other witness: an untagged
# injection would simply vanish into the trunk.
CAP="$RUNDIR/$T-vlan.pcap"
innns $T-p timeout 7 tcpdump -i eth0 -e -nn -c 40 -w "$CAP" \
    "vlan and ip proto ospf" >/dev/null 2>&1 &
CAPPID=$!
sleep 6
wait $CAPPID 2>/dev/null
n31=$(tcpdump -r "$CAP" -nn -e 2>/dev/null | grep -c "vlan 2131.*198.18.131.1 >")
n54=$(tcpdump -r "$CAP" -nn -e 2>/dev/null | grep -c "vlan 2154.*198.18.154.1 >")
[ "${n31:-0}" -ge 1 ] \
    && pass "the router's OSPF egress on VLAN 2131 is tagged with VID 2131 ($n31 frames)" \
    || { fail "no TAGGED OSPF frames from 198.18.131.1 on VID 2131"; tcpdump -r "$CAP" -nn -e 2>/dev/null | head -5 | sed 's/^/  /'; }
[ "${n54:-0}" -ge 1 ] \
    && pass "the router's OSPF egress on VLAN 2154 is tagged with VID 2154 ($n54 frames)" \
    || { fail "no TAGGED OSPF frames from 198.18.154.1 on VID 2154"; tcpdump -r "$CAP" -nn -e 2>/dev/null | head -5 | sed 's/^/  /'; }
# And nothing the router sent went out untagged onto the trunk.
nu=$(innns $T-p timeout 3 tcpdump -i eth0 -nn -c 5 "not vlan and ip proto ospf" 2>/dev/null | grep -c "OSPF")
[ "${nu:-0}" -eq 0 ] && pass "no untagged OSPF appeared on the trunk" || fail "$nu untagged OSPF frames on a tagged trunk"

section "5. Each VLAN's routes land in ITS OWN table"
rib() { rc "$SOCK" show routes "$@" 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 50); do
    rib -table main | grep -qE "203\.0\.113\.0/24" && rib -table red | grep -qE "198\.51\.100\.0/24" && { ok=1; break; }
    sleep 0.5
done
[ -n "$ok" ] && pass "2131's route is in main and 2154's is in red" \
    || { fail "routes did not land in their tables"; echo "  main:"; rib -table main | sed 's/^/    /'; echo "  red:"; rib -table red | sed 's/^/    /'; }
# The half that a single shared table would still pass: they must NOT cross over.
rib -table red  | grep -qE "203\.0\.113\.0/24"  && fail "2131's route leaked into red"  || pass "2131's route is absent from red"
rib -table main | grep -qE "198\.51\.100\.0/24" && fail "2154's route leaked into main" || pass "2154's route is absent from main"

section "6. Traffic forwards on both VLANs"
o=$(innns $T-h ping -c2 -W2 203.0.113.5 2>&1 | grep -cE "bytes from")
[ "${o:-0}" -ge 1 ] && pass "the main-table host reached the prefix learned on VLAN 2131" || fail "no forwarding via VLAN 2131"
o=$(innns $T-r ping -c2 -W2 198.51.100.5 2>&1 | grep -cE "bytes from")
[ "${o:-0}" -ge 1 ] && pass "the red-table host reached the prefix learned on VLAN 2154" || fail "no forwarding via VLAN 2154"

section "7. Withdrawal: one VLAN's peer goes away"
# Down the peer's 2131 device only. Its adjacency drops, its route must leave
# main, and 2154 must be untouched -- a stale route here is a black hole.
innns $T-p ip link set eth0.2131 down
ok=""; for i in $(seq 1 40); do rib -table main | grep -qE "203\.0\.113\.0/24" || { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "2131's route was withdrawn from main when its peer went away" \
    || { fail "2131's route is still in main after the peer went away"; rib -table main | sed 's/^/  /'; }
rib -table red | grep -qE "198\.51\.100\.0/24" && pass "2154's route is untouched by 2131's withdrawal" \
    || fail "2154 lost its route when 2131's peer went down"

section "8. Withdrawal: the mirror is removed by commit"
cat >"$RUNDIR/teraplane2.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}t {
        driver afpacket;
        address 198.18.99.1/24;
        linux-cp on;
        vlan 2131 { address 198.18.131.1/24; }
        vlan 2154 { address 198.18.154.1/24; table red; linux-cp on; }
    }
    ${T}h { driver afpacket; address 10.0.1.1/24; }
    ${T}r { driver afpacket; address 10.0.2.1/24; table red; }
}
routing { table main { } table red { } }
EOF
rc "$SOCK" config load "$RUNDIR/teraplane2.conf" >/dev/null 2>&1
out=$(rc "$SOCK" commit -comment "drop the 2131 mirror" 2>&1)
echo "$out" | grep -qi "commit complete" && pass "the commit applied" || { fail "commit failed: $out"; }
ok=""; for i in $(seq 1 60); do ip link show "$V31" >/dev/null 2>&1 || { ok=1; break; }; sleep 0.1; done
[ -n "$ok" ] && pass "$V31 was deleted when its linux-cp was removed" || fail "$V31 survived the commit that removed it"
ok=""; for i in $(seq 1 60); do ip link show "$V54" >/dev/null 2>&1 && { ok=1; break; }; sleep 0.1; done
[ -n "$ok" ] && pass "$V54 survived a commit that only touched 2131" \
    || { fail "$V54 was destroyed by an unrelated change"; grep -iE "lcp:" "$LASTLOG" | tail -6 | sed 's/^/  /'; }
ip link show "$TAP" >/dev/null 2>&1 && pass "the trunk twin survived too" || fail "the trunk twin was destroyed"

section "9. Untagged behaviour on the trunk is unchanged"
# The regression guard for every existing linux-cp lab: the trunk twin still
# mirrors the parent and still punts its untagged traffic.
ip -o addr show "$TAP" | grep -q "198.18.99.1/24" \
    && pass "the trunk twin still carries the parent's own address" \
    || { fail "the trunk twin lost its untagged address"; ip -o addr show "$TAP" | sed 's/^/  /'; }
# The untagged punt path itself: an ARP-and-ping to the trunk's own address is
# answered by Linux on the twin, exactly as it was before VLANs existed here.
o=$(innns $T-p ping -c2 -W2 198.18.99.1 2>&1 | grep -cE "bytes from")
[ "${o:-0}" -ge 1 ] \
    && pass "untagged traffic to the trunk is still punted to the twin and answered" \
    || fail "the untagged punt path broke: the trunk twin did not answer"

section "10. Healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
frr_stop; rm -rf $FR
finish
