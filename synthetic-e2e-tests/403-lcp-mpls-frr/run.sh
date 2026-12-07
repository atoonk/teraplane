#!/usr/bin/env bash
# 403 — the full MPLS control plane: FRR (zebra + ospfd + ldpd) drives THREE
# Teraplane routers over the Linux Control Plane. OSPF provides reachability,
# LDP allocates labels per FEC, zebra installs the label FIB + encap routes
# into each router's kernel, and Teraplane mirrors and forwards it all.
#
#   hostA - PE1 - P - PE2 - hostB      (each router: teraplane + FRR in its OWN netns
#                                       — co-located zebras would fight over one
#                                       kernel FIB/LFIB in the root ns)
#
# PEs advertise EXPLICIT NULL (so the last hop stays labelled and the payload
# family is unambiguous); P allocates dynamic labels (16+). Proven: LDP
# sessions, labels mirrored into Teraplane, labelled wire segments, end-to-end
# traffic, LDP failure -> unlabelled IP fallback -> recovery.
#
# Convergence needs OSPF (tuned hellos) + LDP session setup + the LDP restart
# exercise: more than the default budget. Run under `make TEST_TIMEOUT=300 ...`.
export SCENARIO_TIMEOUT="${SCENARIO_TIMEOUT:-300}"
source "$(dirname "$0")/../lib/common.sh"
[ -x /usr/lib/frr/ospfd ] && [ -x /usr/lib/frr/ldpd ] || { echo "SKIP: FRR with ldpd not installed"; exit $E2E_SKIP; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit $E2E_SKIP; }
frr_own_instance ospfd ldpd
modprobe mpls_router 2>/dev/null; modprobe mpls_iptunnel 2>/dev/null
[ -e /proc/sys/net/mpls/platform_labels ] || { echo "SKIP: kernel lacks MPLS support"; exit $E2E_SKIP; }
T=e403
S1="$RUNDIR/pe1.sock"; SP="$RUNDIR/p.sock"; S2="$RUNDIR/pe2.sock"
FR1=/run/frr-${T}pe1; FRP=/run/frr-${T}p; FR2=/run/frr-${T}pe2
frr_stop() { for d in $FR1 $FRP $FR2; do for f in "$d"/*.pid; do [ -f "$f" ] && kill -9 "$(cat "$f")" 2>/dev/null; done; done; }
frr_stop; rm -rf $FR1 $FRP $FR2; mkdir -p $FR1 $FRP $FR2; chown frr:frr $FR1 $FRP $FR2

section "Topology: three router netns (teraplane + FRR each) + two hosts"
for ns in $T-pe1 $T-p $T-pe2 $T-ha $T-hb; do nsadd $ns; done
# access links (host ns <-> router ns)
ip link add ${T}a1 netns $T-pe1 type veth peer name eth0 netns $T-ha
ip link add ${T}a2 netns $T-pe2 type veth peer name eth0 netns $T-hb
# core links (router ns <-> router ns)
ip link add ${T}u1 netns $T-pe1 type veth peer name ${T}u2 netns $T-p
ip link add ${T}u3 netns $T-p   type veth peer name ${T}u4 netns $T-pe2
for spec in "$T-pe1 ${T}a1" "$T-pe1 ${T}u1" "$T-p ${T}u2" "$T-p ${T}u3" "$T-pe2 ${T}u4" "$T-pe2 ${T}a2" "$T-ha eth0" "$T-hb eth0"; do
    set -- $spec
    innns "$1" ip link set "$2" up
    innns "$1" ethtool -K "$2" tx off rx off >/dev/null 2>&1
done
innns $T-ha ip addr add 192.0.2.10/24 dev eth0;    innns $T-ha ip route add default via 192.0.2.1
innns $T-hb ip addr add 203.0.113.10/24 dev eth0;  innns $T-hb ip route add default via 203.0.113.1
for ns in $T-pe1 $T-p $T-pe2; do innns $ns sysctl -qw net.mpls.platform_labels=1048575; done

# start_teraplane twin for a netns (same polling, log, and pid bookkeeping)
start_teraplane_ns() {
    local ns="$1" conf="$2" sock="$3"
    LASTLOG="${sock}.log"
    innns "$ns" "$TERAPLANE" -config "$conf" -socket "$sock" -state-dir "" -log-level info >"$LASTLOG" 2>&1 &
    _PIDS+=($!)
    for i in $(seq 1 60); do [ -S "$sock" ] && return 0; sleep 0.1; done
    echo "FATAL: teraplane ($ns) not up; log:"; sed 's/^/    /' "$LASTLOG"; return 1
}

mkconf() { # <hostname> <if1> <addr1> <if2> <addr2>  (both linux-cp; core ifaces get mpls)
    cat <<EOF
system { hostname $1; }
interfaces {
    $2 { driver afpacket; address $3; linux-cp on; }
    $4 { driver afpacket; address $5; linux-cp on; }
}
routing { table main { } }
mpls {
$6
}
EOF
}
mkconf ${T}-pe1 ${T}a1 192.0.2.1/24    ${T}u1 10.1.0.1/30 "    interface ${T}u1;" >"$RUNDIR/pe1.conf"
mkconf ${T}-p   ${T}u2 10.1.0.2/30    ${T}u3 10.2.0.1/30 "    interface ${T}u2;
    interface ${T}u3;" >"$RUNDIR/p.conf"
mkconf ${T}-pe2 ${T}u4 10.2.0.2/30    ${T}a2 203.0.113.1/24 "    interface ${T}u4;" >"$RUNDIR/pe2.conf"
start_teraplane_ns $T-pe1 "$RUNDIR/pe1.conf" "$S1" || { fail "teraplane PE1"; finish; exit 1; }
start_teraplane_ns $T-p   "$RUNDIR/p.conf"   "$SP" || { fail "teraplane P"; finish; exit 1; }
start_teraplane_ns $T-pe2 "$RUNDIR/pe2.conf" "$S2" || { fail "teraplane PE2"; finish; exit 1; }
for tap in lcp-${T}u1 lcp-${T}u2 lcp-${T}u4; do
    ns=$T-pe1; case $tap in *u2) ns=$T-p;; *u4) ns=$T-pe2;; esac
    ok=""; for i in $(seq 1 60); do innns $ns ip link show "$tap" >/dev/null 2>&1 && { ok=1; break; }; sleep 0.1; done
    [ -n "$ok" ] || { fail "TAP $tap never appeared in $ns"; finish; exit 1; }
done
pass "three daemons up, TAP mirrors present"

section "FRR: zebra + ospfd + ldpd per router (explicit-null on the PEs)"
frr_start() { # <ns> <dir> <router-id> <ospf-nets> <ldp-ifaces> <null:yes|no>
    local ns="$1" d="$2" rid="$3" ldpifs="$5" adv=""
    [ "$6" = yes ] && adv=" label local advertise explicit-null"
    cat >"$d/zebra.conf" <<EOF
log file $d/zebra.log
EOF
    { echo "log file $d/ospfd.log"
      for i in $ldpifs; do # fast hellos on the core links (default 10/40 is the whole convergence budget)
          echo "interface $i"
          echo " ip ospf hello-interval 2"
          echo " ip ospf dead-interval 8"
          echo "!"
      done
      echo "router ospf"
      echo " ospf router-id $rid"
      echo " redistribute connected"
      echo " network 10.0.0.0/8 area 0"
      echo "!"; } >"$d/ospfd.conf"
    { echo "log file $d/ldpd.log"
      echo "mpls ldp"
      echo " router-id $rid"
      echo " address-family ipv4"
      echo "  discovery transport-address $rid"
      [ -n "$adv" ] && echo " $adv"
      for i in $ldpifs; do echo "  interface $i"; done
      echo " exit-address-family"
      echo "!"; } >"$d/ldpd.conf"
    chown frr:frr "$d"/*.conf
    innns "$ns" /usr/lib/frr/zebra -d -f "$d/zebra.conf" -i "$d/zebra.pid" -z "$d/zserv.api" --vty_socket "$d" -A 127.0.0.1 2>"$d/zebra.err"
    sleep 0.5
    innns "$ns" /usr/lib/frr/ospfd -d -f "$d/ospfd.conf" -i "$d/ospfd.pid" -z "$d/zserv.api" --vty_socket "$d" -A 127.0.0.1 2>"$d/ospfd.err"
    innns "$ns" /usr/lib/frr/ldpd  -d -f "$d/ldpd.conf"  -i "$d/ldpd.pid"  -z "$d/zserv.api" --vty_socket "$d" -A 127.0.0.1 2>"$d/ldpd.err"
}
frr_start $T-pe1 $FR1 10.1.0.1 "" "lcp-${T}u1" yes
frr_start $T-p   $FRP 10.1.0.2 "" "lcp-${T}u2 lcp-${T}u3" no
frr_start $T-pe2 $FR2 10.2.0.2 "" "lcp-${T}u4" yes
sleep 1
ok=1; for d in $FR1 $FRP $FR2; do [ -f $d/zebra.pid ] && [ -f $d/ospfd.pid ] && [ -f $d/ldpd.pid ] || ok=""; done
[ -n "$ok" ] && pass "FRR zebra+ospfd+ldpd running on all three routers" || { fail "FRR start"; cat $FR1/*.err $FRP/*.err $FR2/*.err 2>/dev/null | sed 's/^/  /'; frr_stop; finish; exit 1; }

section "OSPF adjacencies form, then LDP distributes labels"
# vtysh runs in the root ns; with three FRR instances in three netns its
# --vty_socket multiplexing is unreliable, so convergence is judged where it
# actually matters — the label FIB reaching each Teraplane — not by scraping
# any one FRR. A single reliable OSPF probe confirms the IGP is up at all.
ok=""; for i in $(seq 1 120); do
    vtysh --vty_socket $FRP -c "show ip ospf neighbor" 2>/dev/null | grep -qE "Full" && { ok=1; break; }; sleep 0.5
done
[ -n "$ok" ] && pass "OSPF adjacencies forming (IGP up)" || { fail "OSPF did not converge"; vtysh --vty_socket $FRP -c "show ip ospf neighbor" 2>/dev/null | sed 's/^/  /'; }
# ldpd installs LDP-learned label routes into the kernel LFIB, which Teraplane
# mirrors — the end-to-end proof that LDP sessions came up AND distributed
# bindings, independent of vtysh instance isolation.
mpls_p() { rc "$SP" show mpls 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 240); do
    n=$(mpls_p | grep -cE "linux-cp")
    [ "${n:-0}" -ge 2 ] && { ok=1; break; }; sleep 0.5
done
[ -n "$ok" ] && pass "P mirrors LDP label routes for both directions (>=2 linux-cp)" || { fail "LDP labels not distributed to P"; mpls_p | sed 's/^/  /'; }

section "both PEs import the far-end prefix from FRR (both LSP directions ready)"
rib1() { rc "$S1" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
rib2() { rc "$S2" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 120); do rib1 | grep -qE "^203\.0\.113\.0/24" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "PE1 imported hostB's prefix (203.0.113.0/24)" || { fail "PE1 missing 203.0.113.0/24"; rib1 | sed 's/^/  /'; }
# PE2 must have hostA's prefix too, or the forward ping's REPLY has no route back.
ok=""; for i in $(seq 1 120); do rib2 | grep -qE "^192\.0\.2\.0/24" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "PE2 imported hostA's prefix (192.0.2.0/24)" || { fail "PE2 missing 192.0.2.0/24"; rib2 | sed 's/^/  /'; }

section "end-to-end traffic follows the LSP"
# An ICMP round trip needs BOTH directions live at once; probing one way while
# the other sits idle starves the reply (cold ARP + the reverse LSP settling).
# Warm both directions concurrently (fire-and-forget), then each assertion sees
# a hot bidirectional path.
innns $T-ha ping -i 0.5 -c 120 -W 1 203.0.113.10 >/dev/null 2>&1 &  _PIDS+=($!)
innns $T-hb ping -i 0.5 -c 120 -W 1 192.0.2.10   >/dev/null 2>&1 &  _PIDS+=($!)
expect_eventually "hostA -> hostB across the dynamic LSP" 60 innns $T-ha ping -c 1 -W 1 203.0.113.10
expect_eventually "hostB -> hostA (return LSP)"           30 innns $T-hb ping -c 1 -W 1 192.0.2.10
CAP1="$RUNDIR/link1.pcap"; capture $T-p ${T}u2 "mpls" "$CAP1" # PE1 -> P segment
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "PE1->P carries a dynamic LDP label (16+)" "$CAP1" "MPLS \(label (1[6-9]|[2-9][0-9]+)"
CAP2="$RUNDIR/link2.pcap"; capture $T-pe2 ${T}u4 "mpls" "$CAP2" # P -> PE2 segment
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "P->PE2 carries EXPLICIT NULL (PE2 advertised label 0)" "$CAP2" "MPLS \(label 0,"
expect_show "PE1 counts imposed packets" "$S1" "imposed [1-9][0-9]*" -- show mpls
expect_show "P counts switched packets"  "$SP" "switched [1-9][0-9]*" -- show mpls

section "LDP failure: labels withdraw, traffic falls back to plain IP, then recovers"
kill -9 "$(cat $FRP/ldpd.pid)" 2>/dev/null
gone=""; for i in $(seq 1 60); do mpls_p | grep -qE "linux-cp" || { gone=1; break; }; sleep 0.5; done
[ -n "$gone" ] && pass "P's LDP labels withdrawn after ldpd death" || { fail "stale linux-cp labels on P"; mpls_p | sed 's/^/  /'; }
expect_ping "traffic still flows UNLABELLED (OSPF fallback)" $T-ha 203.0.113.10
CAP3="$RUNDIR/fallback.pcap"; capture $T-p ${T}u2 "icmp or mpls" "$CAP3"
_ping $T-ha "" 203.0.113.10 >/dev/null 2>&1
stop_capture
pcap_has "fallback traffic is plain IP on PE1->P"  "$CAP3" "203\.0\.113\.10: ICMP echo request"
pcap_lacks "no labels remain on the wire"          "$CAP3" "MPLS \(label"
innns $T-p /usr/lib/frr/ldpd -d -f "$FRP/ldpd.conf" -i "$FRP/ldpd.pid" -z "$FRP/zserv.api" --vty_socket "$FRP" -A 127.0.0.1 2>>"$FRP/ldpd.err"
ok=""; for i in $(seq 1 90); do mpls_p | grep -qE "linux-cp" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "LDP restarted: labels re-learned and re-mirrored" || { fail "labels did not return"; mpls_p | sed 's/^/  /'; }
expect_ping "traffic flows again post-recovery" $T-ha 203.0.113.10

section "healthy"
for s in "$S1" "$SP" "$S2"; do
    if rc "$s" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero ($s)"; else pass "panics zero ($(basename $s))"; fi
done
frr_stop; rm -rf $FR1 $FRP $FR2
finish
