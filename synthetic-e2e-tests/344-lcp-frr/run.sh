#!/usr/bin/env bash
# 344 - FRR is our router's control plane, over the Linux Control Plane. FRR
# (zebra + ospfd + bgpd, run directly -- no frrinit/watchfrr/systemd) runs on a
# linux-cp TAP in the root ns, forms an OSPF adjacency AND an eBGP session with a
# peer, and both learned routes are carried into Teraplane's FIB and forwarded.
# Proves the LCP is daemon-agnostic: FRR uses the same netlink/multicast path BIRD
# does (342/343).
#
# FRR-on-this-box gotchas (hard-won): the daemons drop to user `frr`, so their
# runtime dir must be OWNED by frr AND every parent dir must be traversable by frr
# (a private directory under /tmp is not; /run/<dir> is). Do not use frrinit.sh or
# systemd here (watchfrr wrapper + service checks add failure modes a test doesn't
# need); invoke the daemons directly with -d and per-instance -z/-i/--vty_socket.
#
#   peer 10.0.0.2 (BIRD: OSPF 203.0.113.0/24, BGP AS 65010 198.51.100.0/24)
#        --e344a[linux-cp]-- Teraplane (FRR on lcp-e344a) --e344b-- host 10.0.1.2
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 0; }
[ -x /usr/lib/frr/ospfd ] && [ -x /usr/lib/frr/bgpd ] || { echo "SKIP: FRR not installed (apt install frr)"; exit 0; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit 0; }
frr_own_instance ospfd bgpd
T=e344
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"
FR=/run/frr-$T   # frr-owned runtime dir in a frr-traversable path (NOT the scratchpad)
frr_stop() { for d in bgpd ospfd zebra; do [ -f $FR/$d.pid ] && kill -9 "$(cat $FR/$d.pid)" 2>/dev/null; done; }
frr_stop; rm -rf $FR; mkdir -p $FR; chown frr:frr $FR

section "Topology: a BIRD peer on a linux-cp interface + a host on a plain one"
nsadd $T-p; vlink ${T}a $T-p eth0; innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 203.0.113.5/32 dev eth0; innns $T-p ip addr add 198.51.100.5/32 dev eth0
innns $T-p ip route add 10.0.1.0/24 via 10.0.0.1
nsadd $T-h; vlink ${T}b $T-h eth0; innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
ip link set ${T}a arp off 2>/dev/null; sysctl -qw net.ipv4.conf.${T}a.rp_filter=1 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done

section "FRR (zebra + ospfd + bgpd) starts on the linux-cp TAP"
cat >$FR/zebra.conf <<EOF
log file $FR/zebra.log
EOF
cat >$FR/ospfd.conf <<EOF
log file $FR/ospfd.log
interface $TAPA
 ip ospf hello-interval 2
 ip ospf dead-interval 8
!
router ospf
 ospf router-id 10.0.0.1
 network 10.0.0.0/24 area 0
!
EOF
cat >$FR/bgpd.conf <<EOF
log file $FR/bgpd.log
router bgp 65000
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.2 remote-as 65010
 address-family ipv4 unicast
  neighbor 10.0.0.2 activate
 exit-address-family
!
EOF
chown frr:frr $FR/*.conf
/usr/lib/frr/zebra -d -f $FR/zebra.conf -i $FR/zebra.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/zebra.err
sleep 1
/usr/lib/frr/ospfd -d -f $FR/ospfd.conf -i $FR/ospfd.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/ospfd.err
/usr/lib/frr/bgpd  -d -f $FR/bgpd.conf  -i $FR/bgpd.pid  -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/bgpd.err
sleep 1
[ -f $FR/zebra.pid ] && [ -f $FR/ospfd.pid ] && [ -f $FR/bgpd.pid ] && pass "FRR zebra + ospfd + bgpd running (direct invocation)" || { fail "FRR did not start"; cat $FR/*.err 2>/dev/null|sed 's/^/  /'; frr_stop; finish; exit 1; }

section "the peer (BIRD) offers OSPF 203.0.113.0/24 and eBGP 198.51.100.0/24"
cat >"$RUNDIR/bird-p.conf" <<EOF
router id 10.0.0.2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; route 198.51.100.0/24 blackhole; }
protocol ospf v2 ospf4 { ipv4 { import all; export filter { if net = 203.0.113.0/24 then accept; reject; }; }; area 0 { interface "eth0" { type broadcast; hello 2; dead 8; }; }; }
protocol bgp teraplane { local as 65010; neighbor 10.0.0.1 as 65000; ipv4 { import all; export filter { if net = 198.51.100.0/24 then accept; reject; }; }; }
EOF
innns $T-p bird -f -c "$RUNDIR/bird-p.conf" -s "$RUNDIR/bird-p.ctl" >"$RUNDIR/bird-p.log" 2>&1 & _PIDS+=($!)

section "FRR forms the OSPF adjacency and the BGP session over the TAP"
ok=""; for i in $(seq 1 60); do vtysh --vty_socket $FR -c "show ip ospf neighbor" 2>/dev/null | grep -qE "Full" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "OSPF adjacency Full (FRR heard the multicast hellos through the TAP)" || { fail "OSPF adjacency did not form"; vtysh --vty_socket $FR -c "show ip ospf neighbor" 2>/dev/null|sed 's/^/  /'; }
ok=""; for i in $(seq 1 60); do vtysh --vty_socket $FR -c "show bgp neighbors 10.0.0.2" 2>/dev/null | grep -qE "BGP state = Established" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "eBGP session Established (FRR bgpd over the TAP)" || { fail "BGP session not up"; vtysh --vty_socket $FR -c "show bgp summary" 2>/dev/null|sed 's/^/  /'; }

section "both FRR-learned routes reach Teraplane's RIB and forward"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 60); do rib | grep -qE "^203\.0\.113\.0/24" && rib | grep -qE "^198\.51\.100\.0/24" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "OSPF (203.0.113.0/24) + BGP (198.51.100.0/24) routes imported into Teraplane" || { fail "routes not imported"; rib|sed 's/^/  /'; }
o=$(innns $T-h ping -c2 -W2 203.0.113.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "host reached the OSPF prefix through Teraplane" || fail "OSPF forwarding failed"
o=$(innns $T-h ping -c2 -W2 198.51.100.5 2>&1 | grep -cE "bytes from"); [ "$o" -ge 1 ] && pass "host reached the BGP prefix through Teraplane" || fail "BGP forwarding failed"

section "a kernel neighbour flush does not permanently blackhole the routes through it"
# The kernel ages idle neighbours out on its own (RTM_DELNEIGH -> DelLCPNeighbor).
# `ip neigh del` is that event on demand. Both FRR-learned prefixes resolve through
# 10.0.0.2, so if withdrawing it orphans the adjacency the FIB holds -- which it did:
# the entry was deleted along with its resolution list, and the neighbour coming
# straight back built a fresh entry that no adjacency pointed at -- these prefixes
# blackhole for the life of the process, with the RIB still showing them as fine.
nb() { rc "$SOCK" show neighbors 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
nb | grep -qE "10\.0\.0\.2" && pass "10.0.0.2 is resolved before the flush" || fail "next hop not resolved before the flush"
ip neigh del 10.0.0.2 dev "$TAPA" 2>/dev/null
ip neigh flush dev "$TAPA" 2>/dev/null
sleep 0.5
# Re-resolution: the kernel ARPs over the TAP, the reply is punted back, the import
# returns. What matters is not that the row reappears but that traffic moves again.
ok=""; for i in $(seq 1 30); do
  innns $T-h ping -c1 -W1 203.0.113.5 >/dev/null 2>&1 && { ok=1; break; }
  sleep 0.5
done
[ -n "$ok" ] && pass "the OSPF prefix forwards again after the neighbour was flushed and relearned" \
  || { fail "203.0.113.0/24 blackholes after a kernel neighbour flush (orphaned adjacency)"; nb | sed 's/^/  /'; }
o=$(innns $T-h ping -c2 -W2 198.51.100.5 2>&1 | grep -cE "bytes from")
[ "$o" -ge 1 ] && pass "the BGP prefix through the same next hop recovered too" \
  || fail "198.51.100.0/24 did not recover (every route via 10.0.0.2 shares its adjacency)"

section "healthy"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
frr_stop; rm -rf $FR
finish
