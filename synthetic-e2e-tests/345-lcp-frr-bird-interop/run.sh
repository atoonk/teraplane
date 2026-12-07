#!/usr/bin/env bash
# 345 - the interop dream: an FRR router in one namespace, a BIRD router in
# another, and Teraplane in the middle running FRR on its Linux Control Plane
# TAPs. OSPF area 0 spans both links; eBGP sessions terminate on our router from
# both sides. A prefix originated at the FRR peer propagates FRR -> our FRR ->
# BIRD (and vice versa), Teraplane forwards the actual traffic, and the two
# daemons' packets never touch a kernel dataplane -- only the LCP punt path.
#
#   ns-f: FRR  AS 65010  10.0.0.2/24 + 203.0.113.5/32  (OSPF + eBGP with us)
#   ns-b: BIRD AS 65020  10.0.1.2/24 + 198.51.100.5/32 (OSPF + eBGP with us)
#   us:   Teraplane, linux-cp on both ifaces; FRR (AS 65000) on the TAPs.
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
[ -x /usr/lib/frr/ospfd ] && [ -x /usr/lib/frr/bgpd ] || { echo "SKIP: FRR not installed"; exit 0; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit 0; }
frr_own_instance ospfd bgpd
T=e345
SOCK="$RUNDIR/$T.sock"
TAPF="lcp-${T}f"; TAPB="lcp-${T}b"
FRUS=/run/frr-${T}us; FRPF=/run/frr-${T}pf
frr_stop() { for D in $FRUS $FRPF; do for d in bgpd ospfd zebra; do [ -f $D/$d.pid ] && kill -9 "$(cat $D/$d.pid)" 2>/dev/null; done; done; }
frr_stop; rm -rf $FRUS $FRPF; mkdir -p $FRUS $FRPF; chown frr:frr $FRUS $FRPF

# frr_start <dir> <netns|-> : start zebra+ospfd+bgpd from <dir>/*.conf (per-instance
# sockets), optionally inside a network namespace. Files stay in the root mount ns.
frr_start() {
	local D="$1" ns="$2" pfx=""
	[ "$ns" != "-" ] && pfx="ip netns exec $ns"
	chown frr:frr $D/*.conf
	$pfx /usr/lib/frr/zebra -d -f $D/zebra.conf -i $D/zebra.pid -z $D/zserv.api --vty_socket $D -A 127.0.0.1 2>$D/zebra.err || return 1
	sleep 1
	$pfx /usr/lib/frr/ospfd -d -f $D/ospfd.conf -i $D/ospfd.pid -z $D/zserv.api --vty_socket $D -A 127.0.0.1 2>$D/ospfd.err || return 1
	$pfx /usr/lib/frr/bgpd  -d -f $D/bgpd.conf  -i $D/bgpd.pid  -z $D/zserv.api --vty_socket $D -A 127.0.0.1 2>$D/bgpd.err  || return 1
	sleep 1
	[ -f $D/zebra.pid ] && [ -f $D/ospfd.pid ] && [ -f $D/bgpd.pid ]
}

section "Topology: FRR peer (ns) -- Teraplane+FRR (root ns, linux-cp) -- BIRD peer (ns)"
nsadd $T-f; vlink ${T}f $T-f eth0; innns $T-f ip addr add 10.0.0.2/24 dev eth0; innns $T-f ip addr add 203.0.113.5/32 dev eth0
nsadd $T-b; vlink ${T}b $T-b eth0; innns $T-b ip addr add 10.0.1.2/24 dev eth0; innns $T-b ip addr add 198.51.100.5/32 dev eth0
for d in ${T}f ${T}b; do ip link set $d arp off 2>/dev/null; sysctl -qw net.ipv4.conf.$d.rp_filter=1 2>/dev/null; done

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}f { driver afpacket; address 10.0.0.1/24; linux-cp { host-if $TAPF; } }
    ${T}b { driver afpacket; address 10.0.1.1/24; linux-cp { host-if $TAPB; } }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPF" >/dev/null 2>&1 && ip link show "$TAPB" >/dev/null 2>&1 && break; sleep 0.1; done

section "our control plane: FRR (AS 65000) on the two LCP TAPs"
cat >$FRUS/zebra.conf <<EOF
log file $FRUS/zebra.log
EOF
cat >$FRUS/ospfd.conf <<EOF
log file $FRUS/ospfd.log
interface $TAPF
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
interface $TAPB
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
router ospf
 ospf router-id 10.255.0.1
 network 10.0.0.0/24 area 0
 network 10.0.1.0/24 area 0
!
EOF
cat >$FRUS/bgpd.conf <<EOF
log file $FRUS/bgpd.log
router bgp 65000
 bgp router-id 10.255.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.2 remote-as 65010
 neighbor 10.0.1.2 remote-as 65020
!
EOF
frr_start $FRUS - && pass "our FRR (zebra+ospfd+bgpd) up on the TAPs" || { fail "our FRR failed"; cat $FRUS/*.err 2>/dev/null|sed 's/^/  /'; frr_stop; finish; exit 1; }

section "the FRR peer (ns $T-f): OSPF + eBGP, originates 203.0.113.5/32 via BGP"
cat >$FRPF/zebra.conf <<EOF
log file $FRPF/zebra.log
EOF
cat >$FRPF/ospfd.conf <<EOF
log file $FRPF/ospfd.log
interface eth0
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
router ospf
 ospf router-id 10.255.0.2
 network 10.0.0.0/24 area 0
!
EOF
cat >$FRPF/bgpd.conf <<EOF
log file $FRPF/bgpd.log
router bgp 65010
 bgp router-id 10.255.0.2
 no bgp ebgp-requires-policy
 neighbor 10.0.0.1 remote-as 65000
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
!
EOF
frr_start $FRPF $T-f && pass "peer FRR up inside netns $T-f" || { fail "peer FRR failed"; cat $FRPF/*.err 2>/dev/null|sed 's/^/  /'; frr_stop; finish; exit 1; }

section "the BIRD peer (ns $T-b): OSPF + eBGP, originates 198.51.100.5/32"
cat >"$RUNDIR/bird-b.conf" <<EOF
router id 10.255.0.3;
protocol device { }
protocol direct { ipv4; interface "eth0"; }
protocol kernel { ipv4 { import none; export where source != RTS_DEVICE; }; }
protocol ospf v2 ospf4 { ipv4 { import all; export none; }; area 0 { interface "eth0" { type broadcast; hello 2; dead 8; }; }; }
protocol bgp teraplane { local as 65020; neighbor 10.0.1.1 as 65000; ipv4 { import all; export filter { if net = 198.51.100.5/32 then accept; reject; }; }; }
EOF
innns $T-b bird -f -c "$RUNDIR/bird-b.conf" -s "$RUNDIR/bird-b.ctl" >"$RUNDIR/bird-b.log" 2>&1 & _PIDS+=($!)

section "control plane converges: 2 OSPF adjacencies + 2 eBGP sessions on our FRR"
ok=""; for i in $(seq 1 60); do [ "$(vtysh --vty_socket $FRUS -c 'show ip ospf neighbor' 2>/dev/null | grep -cE 'Full')" -ge 2 ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "our FRR has OSPF Full with BOTH the FRR peer and the BIRD peer" || { fail "OSPF adjacencies incomplete"; vtysh --vty_socket $FRUS -c "show ip ospf neighbor" 2>/dev/null|sed 's/^/  /'; }
ok=""; for i in $(seq 1 60); do [ "$(vtysh --vty_socket $FRUS -c 'show bgp neighbors' 2>/dev/null | grep -cE 'BGP state = Established')" -ge 2 ] && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "our FRR has eBGP Established with BOTH peers (FRR AS 65010, BIRD AS 65020)" || { fail "BGP sessions incomplete"; vtysh --vty_socket $FRUS -c "show bgp summary" 2>/dev/null|sed 's/^/  /'; }

section "routes propagate across: each peer's prefix reaches the other THROUGH us"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 60); do rib | grep -qE "^203\.0\.113\.5/32" && rib | grep -qE "^198\.51\.100\.5/32" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "Teraplane's RIB holds both peers' prefixes (via the LCP netlink import)" || { fail "prefixes missing from our RIB"; rib|sed 's/^/  /'; }
ok=""; for i in $(seq 1 40); do innns $T-f ip route show 198.51.100.5 2>/dev/null | grep -q "via 10.0.0.1" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the FRR peer learned BIRD's prefix through us (via 10.0.0.1)" || { fail "FRR peer missing BIRD's prefix"; innns $T-f ip route|sed 's/^/  /'; }
ok=""; for i in $(seq 1 40); do innns $T-b ip route show 203.0.113.5 2>/dev/null | grep -q "via 10.0.1.1" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "the BIRD peer learned FRR's prefix through us (via 10.0.1.1)" || { fail "BIRD peer missing FRR's prefix"; innns $T-b ip route|sed 's/^/  /'; }

section "end-to-end: FRR-side host <-> BIRD-side host, forwarded by Teraplane"
o=$(innns $T-f ping -c3 -W2 -I 203.0.113.5 198.51.100.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "FRR side (203.0.113.5) reached BIRD side (198.51.100.5) through Teraplane" || fail "FRR->BIRD ping failed"
o=$(innns $T-b ping -c3 -W2 -I 198.51.100.5 203.0.113.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "BIRD side reached FRR side through Teraplane" || fail "BIRD->FRR ping failed"

section "OSPF specifically carried topology across the area (through our router)"
innns $T-f ip route show 10.0.1.0/24 2>/dev/null | grep -qE "via 10.0.0.1" && pass "FRR peer learned the far link (10.0.1.0/24) via OSPF through us" || { fail "OSPF inter-link route missing on the FRR peer"; innns $T-f ip route|sed 's/^/  /'; }

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
frr_stop; rm -rf $FRUS $FRPF
finish
