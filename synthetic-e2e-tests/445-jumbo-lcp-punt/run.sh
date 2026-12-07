#!/usr/bin/env bash
# 445 - Jumbo frames through the Linux Control Plane. A 9000-byte MTU on a
# linux-cp interface has to hold on BOTH halves of the punt path: RX punt
# (wire -> pool buffer -> TAP write, the kernel's 64 KiB reader) and inject
# (kernel -> TAP read -> TxRaw -> pool buffer -> wire). The TAP netdev's MTU
# follows the config, so the kernel builds 9000-byte IP packets for the
# router's own traffic and the routing daemon advertises 9000 in its OSPF
# DBDs (the DBD MTU check is the natural end-to-end probe: a mismatch never
# leaves ExStart).
#
#   peer 10.0.0.2 (BIRD OSPF, announces 203.0.113.0/24, mtu 9000)
#        --e445a[linux-cp, mtu 9000]-- Teraplane (FRR ospfd on lcp-e445a) --e445b[mtu 9000]-- host 10.0.1.2
source "$(dirname "$0")/../lib/common.sh"
command -v bird >/dev/null 2>&1 || { echo "SKIP: bird not installed"; exit 77; }
[ -x /usr/lib/frr/ospfd ] || { echo "SKIP: FRR not installed (apt install frr)"; exit 77; }
id frr >/dev/null 2>&1 || { echo "SKIP: no frr user"; exit 77; }
frr_own_instance ospfd
T=e445
SOCK="$RUNDIR/$T.sock"
TAPA="lcp-${T}a"
FR=/run/frr-$T
frr_stop() { for d in ospfd zebra; do [ -f $FR/$d.pid ] && kill -9 "$(cat $FR/$d.pid)" 2>/dev/null; done; }
frr_stop; rm -rf $FR; mkdir -p $FR; chown frr:frr $FR

section "Topology: a jumbo OSPF peer on a linux-cp interface + a jumbo host on a plain one"
nsadd $T-p; vlink ${T}a $T-p eth0; innns $T-p ip addr add 10.0.0.2/24 dev eth0
innns $T-p ip addr add 203.0.113.5/32 dev eth0; innns $T-p ip route add 10.0.1.0/24 via 10.0.0.1
nsadd $T-h; vlink ${T}b $T-h eth0; innns $T-h ip addr add 10.0.1.2/24 dev eth0; innns $T-h ip route add default via 10.0.1.1
for l in ${T}a ${T}b; do ip link set $l mtu 9000; done
innns $T-p ip link set eth0 mtu 9000; innns $T-h ip link set eth0 mtu 9000
ip link set ${T}a arp off 2>/dev/null; sysctl -qw net.ipv4.conf.${T}a.rp_filter=1 2>/dev/null

cat >"$RUNDIR/teraplane.conf" <<EOF
system { hostname $T; }
interfaces {
    ${T}a { driver afpacket; address 10.0.0.1/24; mtu 9000; linux-cp on; }
    ${T}b { driver afpacket; address 10.0.1.1/24; mtu 9000; }
}
routing { table main { } }
EOF
start_teraplane "$RUNDIR/teraplane.conf" "$SOCK" || { fail "teraplane start"; finish; exit 1; }
for i in $(seq 1 40); do ip link show "$TAPA" >/dev/null 2>&1 && break; sleep 0.1; done

section "the TAP carries the interface's MTU"
m=$(ip -o link show "$TAPA" 2>/dev/null | sed -n 's/.* mtu \([0-9]*\) .*/\1/p')
[ "$m" = 9000 ] && pass "$TAPA mtu 9000 (follows the config)" || fail "$TAPA mtu is '$m', expected 9000"
ok=""; for i in $(seq 1 40); do ip -4 addr show "$TAPA" 2>/dev/null | grep -q "10.0.0.1/24" && { ok=1; break; }; sleep 0.1; done
[ -n "$ok" ] && pass "10.0.0.1/24 mirrored onto the TAP" || fail "TAP address missing"

section "RX punt: a 9000-byte ping to the LCP address is answered by the kernel through the TAP"
# The echo request is punted up the TAP (frame -> pool buffer -> TAP write) and
# the kernel's reply comes back down it (TAP read -> TxRaw). Both legs have to
# carry the full 8972-byte payload; the capture on the TAP proves it was the
# kernel, not the in-graph responder, that answered.
capture root "$TAPA" "icmp" "$RUNDIR/tap-echo.pcap"
o=$(innns $T-p ping -M do -c 3 -W 2 -s 8972 10.0.0.1 2>&1); r=$(echo "$o" | grep -cE "^8980 bytes from")
stop_capture
[ "$r" -ge 3 ] && pass "3/3 8972-byte DF echoes answered ($r replies)" || { fail "jumbo ping to the LCP address: $r/3"; echo "$o" | tail -3 | sed 's/^/  /'; }
n=$(tcpdump -n -r "$RUNDIR/tap-echo.pcap" 2>/dev/null | grep -c "ICMP echo request.*length 8980")
[ "$n" -ge 3 ] && pass "$n full-size echo requests punted up the TAP" || { fail "echo requests on the TAP: $n"; tcpdump -n -r "$RUNDIR/tap-echo.pcap" 2>/dev/null | head -5 | sed 's/^/  /'; }
n=$(tcpdump -n -r "$RUNDIR/tap-echo.pcap" 2>/dev/null | grep -c "ICMP echo reply.*length 8980")
[ "$n" -ge 3 ] && pass "$n full-size echo replies injected down the TAP (kernel-originated)" || fail "echo replies on the TAP: $n"

section "inject: the kernel's own 9000-byte packet leaves the wire whole via TxRaw"
capture $T-p eth0 "icmp" "$RUNDIR/peer-echo.pcap"
o=$(ping -I "$TAPA" -M do -c 3 -W 2 -s 8972 10.0.0.2 2>&1); r=$(echo "$o" | grep -cE "^8980 bytes from")
stop_capture
[ "$r" -ge 3 ] && pass "root ns pinged the peer at 8972 bytes DF through the TAP ($r replies)" || { fail "kernel-originated jumbo ping: $r/3"; echo "$o" | tail -3 | sed 's/^/  /'; }
n=$(tcpdump -n -e -r "$RUNDIR/peer-echo.pcap" 2>/dev/null | grep "10.0.0.1 > 10.0.0.2: ICMP echo request" | grep -c "length 9014:")
[ "$n" -ge 3 ] && pass "$n 9014-byte frames from the router reached the peer (TxRaw did not truncate)" || { fail "jumbo frames at the peer: $n"; tcpdump -n -e -r "$RUNDIR/peer-echo.pcap" 2>/dev/null | head -4 | sed 's/^/  /'; }

section "a 9000-byte UDP datagram to a root-ns socket (the TCP/UDP punt is the same path as ICMP)"
python3 - "$RUNDIR/udp.out" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.bind(("10.0.0.1", 6445))
got = []
try:
    for _ in range(3):
        d, a = s.recvfrom(65535); got.append((len(d), d == bytes([0x45]) * 8972))
except socket.timeout:
    pass
open(sys.argv[1], "w").write("\n".join(f"{l} {ok}" for l, ok in got) + "\n")
PY
_PIDS+=($!); sleep 0.5
innns $T-p python3 - <<'PY'
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 10, 2)  # IP_MTU_DISCOVER = IP_PMTUDISC_DO
for _ in range(3):
    s.sendto(bytes([0x45]) * 8972, ("10.0.0.1", 6445)); time.sleep(0.05)
PY
for i in $(seq 1 60); do [ -s "$RUNDIR/udp.out" ] && break; sleep 0.1; done
n=$(grep -c "^8972 True$" "$RUNDIR/udp.out" 2>/dev/null)
[ "$n" -ge 3 ] && pass "3 x 8972-byte UDP datagrams delivered intact to the root-ns socket" || { fail "jumbo UDP to the LCP address: $n/3"; cat "$RUNDIR/udp.out" 2>/dev/null | sed 's/^/  /'; }

section "FRR ospfd on the TAP: the DBD carries MTU 9000 and the adjacency reaches Full"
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
chown frr:frr $FR/*.conf
/usr/lib/frr/zebra -d -f $FR/zebra.conf -i $FR/zebra.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/zebra.err
sleep 1
/usr/lib/frr/ospfd -d -f $FR/ospfd.conf -i $FR/ospfd.pid -z $FR/zserv.api --vty_socket $FR -A 127.0.0.1 2>$FR/ospfd.err
sleep 1
[ -f $FR/zebra.pid ] && [ -f $FR/ospfd.pid ] && pass "FRR zebra + ospfd running" || { fail "FRR did not start"; cat $FR/*.err 2>/dev/null|sed 's/^/  /'; frr_stop; finish; exit 1; }
cat >"$RUNDIR/bird-p.conf" <<EOF
router id 10.0.0.2;
protocol device { }
protocol static { ipv4; route 203.0.113.0/24 blackhole; }
protocol ospf v2 ospf4 { ipv4 { import all; export where source = RTS_STATIC; }; area 0 { interface "eth0" { type broadcast; hello 2; dead 8; }; }; }
EOF
capture root "$TAPA" "proto ospf" "$RUNDIR/ospf.pcap"
innns $T-p bird -f -c "$RUNDIR/bird-p.conf" -s "$RUNDIR/bird-p.ctl" >"$RUNDIR/bird-p.log" 2>&1 & _PIDS+=($!)
ok=""; for i in $(seq 1 60); do vtysh --vty_socket $FR -c "show ip ospf neighbor" 2>/dev/null | grep -qE "Full" && { ok=1; break; }; sleep 0.5; done
stop_capture
[ -n "$ok" ] && pass "OSPF adjacency Full over the jumbo TAP" || { fail "OSPF adjacency did not form"; vtysh --vty_socket $FR -c "show ip ospf neighbor" 2>/dev/null|sed 's/^/  /'; }
vtysh --vty_socket $FR -c "show ip ospf interface $TAPA" 2>/dev/null | grep -qE "MTU 9000 bytes" && pass "ospfd sees the TAP at MTU 9000" || { fail "ospfd MTU on the TAP"; vtysh --vty_socket $FR -c "show ip ospf interface $TAPA" 2>/dev/null | grep -i mtu | sed 's/^/  /'; }
n=$(tcpdump -n -v -r "$RUNDIR/ospf.pcap" 2>/dev/null | grep -A3 "Database Description" | grep -c "MTU: 9000")
[ "$n" -ge 2 ] && pass "$n Database Description packets carried mtu 9000 (both directions punted/injected)" || { fail "DBD mtu 9000 seen $n times"; tcpdump -n -v -r "$RUNDIR/ospf.pcap" 2>/dev/null | grep -A3 "Database Description" | head -8 | sed 's/^/  /'; }

section "the OSPF-learned route forwards a jumbo end to end"
rib() { rc "$SOCK" show rib 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'; }
ok=""; for i in $(seq 1 60); do rib | grep -qE "^203\.0\.113\.0/24" && { ok=1; break; }; sleep 0.5; done
[ -n "$ok" ] && pass "203.0.113.0/24 imported into Teraplane from FRR" || { fail "route not imported"; rib|sed 's/^/  /'; }
o=$(innns $T-h ping -M do -c 3 -W 2 -s 8972 203.0.113.5 2>&1); r=$(echo "$o" | grep -cE "^8980 bytes from")
[ "$r" -ge 3 ] && pass "host -> OSPF prefix at 8972 bytes DF ($r/3), through the learned route" || { fail "jumbo forwarding over the OSPF route: $r/3"; echo "$o" | tail -3 | sed 's/^/  /'; }

section "healthy"
export ST=$(api "$SOCK" http://x/v1/state/interfaces)
python3 - <<'PY' && pass "no oversize/drop counters on either port" || fail "port counters"
import json, os, sys
d = json.loads(os.environ["ST"]); ifs = d.get("result", d) if isinstance(d, dict) else d
bad = 0
for i in ifs:
    if not i["name"].startswith("e445"): continue
    print(f"  {i['name']}: rx={i.get('rxPackets',0)} tx={i.get('txPackets',0)} rxOversize={i.get('rxOversize',0)} txOversize={i.get('txOversize',0)} txDrops={i.get('txDrops',0)}")
    if i.get("rxOversize",0) or i.get("txOversize",0) or i.get("txDrops",0) or not i.get("rxPackets",0) or not i.get("txPackets",0): bad += 1
sys.exit(1 if bad else 0)
PY
# The linux-cp port transmitted the kernel's 3 echo replies + 3 root-ns echo
# requests + 3 forwarded echoes + OSPF hellos/DBDs/LSAs: TxRaw bypasses the tx
# node and used to leave `show interfaces` at 3 tx for all of that.
tx=$(python3 -c 'import json,os; print([i.get("txPackets",0) for i in json.loads(os.environ["ST"])["result"] if i["name"]=="e445a"][0])')
[ "$tx" -ge 12 ] && pass "e445a tx=$tx counts the injected control-plane frames" || fail "e445a tx=$tx: TxRaw frames are not accounted on the port"
c=$(rc "$SOCK" show counters 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk '$1=="drop" && ($2=="bad-length"||$2=="no-buffer") {s+=$3} END{print s+0}')
[ "$c" = 0 ] && pass "no bad-length/no-buffer drops (TxRaw never hit the pool ceiling)" || fail "bad-length/no-buffer drops: $c"
if rc "$SOCK" show counters 2>/dev/null | grep -qiE "panic.*[1-9]"; then fail "panics nonzero"; else pass "panics counter is zero"; fi
frr_stop; rm -rf $FR
finish
