#!/usr/bin/env bash
# CGNAT attribution logging and flow export to a collector behind a DPDK/vfio
# port: the defect a code review found, on the hardware it was found on.
#
#   DUT  ash-2 eno2 = X550 bound to vfio-pci (no kernel netdev)
#        dp0.2131 192.168.0.2/24 nat inside    dp0.2154 192.168.4.2/24 nat outside
#   peer ash-3 eno2 kernel ixgbe: vlan.2131 192.168.0.3 (the subscriber),
#        vlan.2154 192.168.4.3 (the collector)
#
# The DUT kernel routes 192.168.4.0/24 out its management default, so a kernel
# socket "sends" every record to the internet and counts it sent. The script
# runs the parent of the fix (OLD) first, to prove the setup reproduces that,
# then the fix (NEW), and checks delivery datagram for datagram.
#
# Only eno2 is touched. eno1 is management and never named except to check it
# is still there; the script refuses to run unless eno2 is alone in its IOMMU
# group.
#
# Usage: DUT=root@host PEER=root@host OLD=path NEW=path RC=path bash rig-tests/x550-natlog.sh
set -u
DUT=${DUT:?}; PEER=${PEER:?}; OLD=${OLD:?}; NEW=${NEW:?}; RCBIN=${RC:?}
SSH=${SSH:-ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10}
SCP=${SCP:-scp -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR}
COLL=${COLL:-$(dirname "$0")/../synthetic-e2e-tests/369-cgnat-logging/collector.py}
D=/root/tpn; SOCK=$D/n.sock; CONF=$D/n.conf
IFACE=eno2; MGMT=eno1

pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
d()   { timeout 150 $SSH "$DUT" "$@"; }
p()   { timeout 150 $SSH "$PEER" "$@"; }
rc()  { d "$D/teractl -socket $SOCK $*"; }

sec "0. safety"
BDF=$(d "cat /root/tp/.bdf 2>/dev/null || basename \$(readlink -f /sys/class/net/$IFACE/device)" | tr -d '\r\n')
MBDF=$(d "basename \$(readlink -f /sys/class/net/$MGMT/device)" | tr -d '\r\n')
[ -n "$BDF" ] && [ "$BDF" != "$MBDF" ] || { echo "REFUSING: eno2=$BDF mgmt=$MBDF"; exit 1; }
GRP=$(d "ls /sys/bus/pci/devices/$BDF/iommu_group/devices/" | tr -d '\r' | tr '\n' ' ')
[ "$(echo $GRP)" = "$BDF" ] && ok "eno2 is $BDF, alone in its IOMMU group (management is $MBDF)" || { bad "IOMMU group: $GRP"; exit 1; }

sec "1. stage"
d "mkdir -p $D"; p "mkdir -p $D"
$SCP "$OLD" "$DUT:$D/teraplane.old"; $SCP "$NEW" "$DUT:$D/teraplane.new"; $SCP "$RCBIN" "$DUT:$D/teractl"
$SCP "$COLL" "$PEER:$D/collector.py"; $SCP "$COLL" "$DUT:$D/collector.py"
d "sysctl -w vm.nr_hugepages=1024 >/dev/null; modprobe vfio-pci; dpdk-devbind.py -s | grep -q '$BDF.*drv=vfio-pci' || { ip link set $IFACE down 2>/dev/null; dpdk-devbind.py --bind=vfio-pci $BDF; }; true"
d "test -e /sys/class/net/$IFACE" && bad "eno2 still has a netdev" || ok "eno2 is on vfio-pci: the kernel has no netdev for it"
R=$(d "ip route get 192.168.4.3" | head -1)
echo "$R" | grep -q "dev $MGMT" && ok "premise: the DUT kernel routes the collector out management ($R)" \
    || bad "premise: the kernel route to the collector is '$R'"
p "ip link show vlan.2154 >/dev/null 2>&1 || { ip link add link $IFACE name vlan.2154 type vlan id 2154; ip addr add 192.168.4.3/24 dev vlan.2154; ip link set vlan.2154 up; }
   ip link show vlan.2131 >/dev/null 2>&1 || { ip link add link $IFACE name vlan.2131 type vlan id 2131; ip addr add 192.168.0.3/24 dev vlan.2131; ip link set vlan.2131 up; }
   ip -br addr show vlan.2131 | grep -q 192.168.0.3/ || ip addr add 192.168.0.3/24 dev vlan.2131
   ethtool -K $IFACE rxvlan off txvlan off rx-vlan-filter off 2>/dev/null
   ip route replace 198.18.0.0/24 via 192.168.0.2 dev vlan.2131; true" >/dev/null 2>&1

d "cat > $CONF" <<CONF
system {
    hostname x550natlog;
    flows {
        export {
            collector 192.168.4.3 { port 2055; format netflow-v9; }
            collector 127.0.0.1   { port 12055; format netflow-v9; }
            active-timeout 10;
        }
    }
}
interfaces {
    dp0 { driver dpdk; queues 2;
          dpdk { device $BDF; }
          vlan 2131 { address 192.168.0.2/24; nat inside; }
          vlan 2154 { address 192.168.4.2/24; nat outside; } }
}
nat {
    pool public { prefix 198.51.100.64/29; }
    cgnat subs { from 192.168.0.0/24; pool public; port-block-size 128; }
    logging {
        collector 192.168.4.3 { format syslog; port 5514; }
        collector 192.168.4.3 { format ipfix;  port 4739; }
        collector 192.168.4.3 { format syslog; port 5516; source 192.168.4.2; }
        collector 192.168.4.9 { format syslog; port 5514; }
        collector 127.0.0.1   { format syslog; port 15515; }
    }
}
routing { table main { route 198.18.0.0/24 { next-hop 192.168.4.3; } } }
CONF

# phase <old|new>: run one daemon, drive records, report.
phase() {
    local which=$1 out=$D/coll-$1.txt sout=$D/pinned-$1.txt lout=$D/local-$1.txt
    sec "2.$which daemon: teraplane.$which"
    d "pkill -9 -f 'tpn/teraplane[.]' 2>/dev/null; sleep 2; rm -f $SOCK; true"
    p "kill \$(cat $D/*.pid 2>/dev/null) 2>/dev/null; rm -f $D/*.pid $out $sout $D/nf-$which.txt; true"
    d "kill \$(cat $D/*.pid 2>/dev/null) 2>/dev/null; rm -f $D/*.pid $lout; true"
    # collectors: the real one behind the dataplane port, a second port for
    # the pinned-source collector, a netflow counter, and a loopback one on
    # the DUT for the kernel path.
    p "cd $D; setsid python3 -u collector.py 5514 4739 $out 192.168.4.3 >/dev/null 2>&1 < /dev/null & echo \$! > c1.pid
       setsid python3 -u collector.py 5516 4749 $sout 192.168.4.3 >/dev/null 2>&1 < /dev/null & echo \$! > c2.pid
       setsid python3 -u -c 'import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind((\"192.168.4.3\",2055))
f=open(sys.argv[1],\"a\",buffering=1)
while True:
    b,a=s.recvfrom(65535); f.write(\"NF %s fs=%d\\n\" % (a[0], int.from_bytes(b[20:22], \"big\")))' $D/nf-$which.txt >/dev/null 2>&1 < /dev/null & echo \$! > c3.pid; sleep 1; true"
    d "cd $D; setsid python3 -u collector.py 15515 14741 $lout 127.0.0.1 >/dev/null 2>&1 < /dev/null & echo \$! > c4.pid; true"
    d "setsid $D/teraplane.$which -config $CONF -socket $SOCK -state-dir '' -log-level info > $D/$which.log 2>&1 < /dev/null & sleep 14; true"
    d "test -S $SOCK" || { bad "$which: daemon did not come up"; d "tail -5 $D/$which.log"; return; }
    p "ping -c2 -W1 192.168.4.2 >/dev/null; ping -c2 -W1 192.168.0.2 >/dev/null; true"
    # synthetic records through the real exporter, a real allocation, flow export
    for i in 1 2 3; do rc "test nat logging" >/dev/null 2>&1; sleep 0.3; done
    # the subscriber: three UDP flows from 192.168.0.3 through the NAT (the peer has no nc)
    p "python3 -c 'import socket
for port in (7001, 7002, 7003):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b\"q\", (\"198.18.0.1\", port))'; true"
    rc "test flows export" >/dev/null 2>&1
    sleep 6
    rc "show nat logging" | sed 's/^/    /'
    rc "show flows" | grep -E "^export|^ +[0-9]" | sed 's/^/    /'
    NL=$(rc "-json show nat logging")
    # stat <addr:port> <field>
    stat() { echo "$NL" | python3 -c "
import json,sys
for c in json.load(sys.stdin).get('collectors') or []:
    if '%s:%d'%(c['address'],c['port'])=='$1': print(c.get('$2','')); break" 2>/dev/null; }
    S1=$(stat 192.168.4.3:5514 sent); F1=$(stat 192.168.4.3:5514 failed)
    SI=$(stat 192.168.4.3:4739 sent)
    SP=$(stat 192.168.4.3:5516 sent); S9=$(stat 192.168.4.9:5514 sent); F9=$(stat 192.168.4.9:5514 failed)
    E9=$(stat 192.168.4.9:5514 lastError); SL=$(stat 127.0.0.1:15515 sent)
    T1=$(stat 192.168.4.3:5514 transport); TL=$(stat 127.0.0.1:15515 transport); TP=$(stat 192.168.4.3:5516 transport)
    G1=$(p "grep -c '^DGRAM syslog' $out" | tr -d '\r'); GI=$(p "grep -c '^DGRAM ipfix' $out" | tr -d '\r')
    GP=$(p "grep -c '^DGRAM syslog' $sout" | tr -d '\r'); GL=$(d "grep -c '^DGRAM syslog' $lout" | tr -d '\r')
    GN=$(p "grep -c '^NF' $D/nf-$which.txt" | tr -d '\r')
    SRC=$(p "grep -m1 '^DGRAM' $out | awk '{print \$3}'" | tr -d '\r')
    PB=$(p "grep -m1 '^SYSLOG PBADD' $out" | tr -d '\r')
    echo "    syslog 192.168.4.3:5514 sent=$S1 failed=$F1 received=$G1 via=$T1"
    echo "    ipfix  192.168.4.3:4739 sent=$SI received=$GI"
    echo "    pinned 192.168.4.3:5516 sent=$SP received=$GP via=$TP"
    echo "    nexthop-less 192.168.4.9 sent=$S9 failed=$F9 lastErr=$E9"
    echo "    loopback 127.0.0.1 sent=$SL received=$GL via=$TL"
    echo "    netflow datagrams received at 192.168.4.3:2055: $GN"
    if [ "$which" = old ]; then
        [ "${S1:-0}" -gt 0 ] && [ "${G1:-0}" = 0 ] \
            && ok "OLD reproduces the bug: sent=$S1, the collector behind the vfio port received 0" \
            || bad "OLD did not reproduce: sent=$S1 received=$G1"
        [ "${GN:-0}" = 0 ] && ok "OLD: flow export reached the collector 0 times" || bad "OLD: netflow arrived ($GN)"
    else
        [ "${G1:-0}" -ge 1 ] && [ "$S1" = "$G1" ] && ok "syslog: sent $S1, the collector received $G1, datagram for datagram" \
            || bad "syslog: sent=$S1 received=$G1"
        [ "${GI:-0}" -ge 1 ] && [ "$SI" = "$GI" ] && ok "ipfix: sent $SI, received $GI" || bad "ipfix: sent=$SI received=$GI"
        FI=$(stat 192.168.4.3:4739 failed)
        [ "${FI:-1}" = 0 ] && [ "${F1:-1}" = 0 ] && ok "a clean boot books no failures against the healthy collectors (ipfix $FI, syslog $F1)" \
            || bad "failures booked across a clean boot: ipfix=$FI syslog=$F1 ($(stat 192.168.4.3:4739 lastError))"
        ORPH=$(p "grep -c '^IPFIX-ORPHAN' $out" | tr -d '\r')
        p "grep -q '^IPFIX-TEMPLATE' $out" && [ "${ORPH:-0}" = 0 ] \
            && ok "the IPFIX collector learned the templates sent at start-up (no orphan data sets)" \
            || bad "the IPFIX collector saw $ORPH data sets with no template: the start-up templates did not arrive"
        [ "$SRC" = "192.168.4.2:" ] || echo "$SRC" | grep -q '^192\.168\.4\.2:' && ok "records arrive from the dataplane interface's address ($SRC)" \
            || bad "record source is '$SRC'"
        [ -n "$PB" ] && ok "a real port-block allocation was logged: $(echo $PB | cut -c1-80)" || bad "no PBADD for the real subscriber traffic"
        echo "$T1" | grep -q "^dataplane via" && ok "VIA says $T1" || bad "transport for 192.168.4.3 is '$T1'"
        [ "${GP:-0}" -ge 1 ] && [ "$SP" = "$GP" ] && echo "$TP" | grep -q dataplane \
            && ok "the source-pinned collector: sent $SP, received $GP, $TP" || bad "pinned: sent=$SP received=$GP via=$TP"
        [ "${S9:-0}" = 0 ] && [ "${F9:-0}" -gt 0 ] && ok "the next-hop-less collector is FAILED ($F9), never sent ($E9)" \
            || bad "192.168.4.9: sent=$S9 failed=$F9"
        [ "$TL" = kernel ] && [ "${GL:-0}" -ge 1 ] && [ "$SL" = "$GL" ] && ok "the loopback collector stays on the kernel: sent $SL, received $GL" \
            || bad "loopback: via=$TL sent=$SL received=$GL"
        [ "${GN:-0}" -ge 1 ] && ok "flow export (NetFlow v9) reached 192.168.4.3: $GN datagrams" || bad "no netflow datagrams arrived"
        NF1=$(p "head -1 $D/nf-$which.txt" | tr -d '\r')
        echo "$NF1" | grep -q "fs=0$" && ok "the first NetFlow datagram the collector got carries the templates ($NF1)" \
            || bad "the first NetFlow datagram is not a template flowset: $NF1"
        FX=$(rc "show flows" | grep "192.168.4.3:2055")
        echo "$FX" | grep -q "dataplane via" && ok "show flows names the path: $(echo $FX | grep -o '(dataplane via [^)]*)')" || bad "show flows line: $FX"
    fi
    d "pkill -9 -f 'tpn/teraplane[.]' 2>/dev/null; sleep 2; true"
}

phase old
phase new

sec "3. clean up (eno2 left on vfio-pci, as found)"
p "kill \$(cat $D/*.pid 2>/dev/null) 2>/dev/null; rm -f $D/*.pid; ip route del 198.18.0.0/24 2>/dev/null; true"
d "kill \$(cat $D/*.pid 2>/dev/null) 2>/dev/null; rm -f $D/*.pid; true"
d "ip -br addr show $MGMT >/dev/null" && ok "management untouched" || bad "management changed"

echo
echo -e "\033[1m$pass passed, $fail failed\033[0m"
[ "$fail" -eq 0 ]
