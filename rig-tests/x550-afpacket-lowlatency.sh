#!/usr/bin/env bash
# AF_PACKET low-latency receive (the default; TERAPLANE_AFPACKET_LOW_LATENCY=0
# is the block ring) on a real NIC: the Ashburn X550 trio, no network namespaces. The mode was built on
# veth and virtio; this is the same comparison on ixgbe, where the NIC strips
# the VLAN tag and coalesces TCP into super-frames before the socket sees them.
#
#   ash-2 vlan.2131                ash-1 Teraplane (this box), eno2, driver afpacket     ash-3 vlan.2154
#   198.18.131.2 ----VLAN 2131---- 198.18.131.1 | 198.18.154.1 ----VLAN 2154---- 198.18.154.3
#
# Two arms, the same config and the same traffic: the block ring (the knob at
# 0), then the low-latency ring with nothing set, which is what ships. Each arm
# proves its mode on the socket (ss: ver:2 is TPACKET_V3, the block ring;
# ver:1 with cpy_thresh:1 is the low-latency ring).
#
# AF_PACKET is a tap: ash-1's kernel also sees every frame, and with
# ip_forward on it would route the copies out its default route, which is the
# management port. Two blackhole routes for the test prefixes stop that, and
# are removed at the end.
#
# Only eno2 is touched, on every box. eno1 is management and is never named
# except to prove it is a different PCI function.
#
# Usage: ASH2=root@host ASH3=root@host BIN=dir bash rig-tests/x550-afpacket-lowlatency.sh [block|lowlat|all]
#        HOLD=<file> pauses each arm, once it forwards, while that file exists (to look by hand).
set -u
ASH2=${ASH2:?}; ASH3=${ASH3:?}; BIN=${BIN:?}; MODE=${1:-all}
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR"
SCP="scp -q -o BatchMode=yes -o LogLevel=ERROR"
IF=eno2; MGMT=eno1
D=/root/tpd/x550ll; SOCK=$D/api.sock; CONF=$D/ll.conf
TP=$BIN/teraplane; TC="$BIN/teractl -socket $SOCK"
G1=198.18.131.1; G2=198.18.154.1; H2=198.18.131.2; H3=198.18.154.3
N1=198.18.131.0/24; N2=198.18.154.0/24
pass=0; fail=0; DPID=
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
a2()  { timeout 180 $SSH "$ASH2" "$@"; }
a3()  { timeout 180 $SSH "$ASH3" "$@"; }
# gt A B: A > B, floats
gt()  { awk -v a="$1" -v b="$2" 'BEGIN{exit !(a+0 > b+0)}'; }

sec "0. safety"
BDF=$(basename "$(readlink -f /sys/class/net/$IF/device)"); MBDF=$(basename "$(readlink -f /sys/class/net/$MGMT/device)")
[ -n "$BDF" ] && [ "$BDF" != "$MBDF" ] || { echo "REFUSING: eno2=$BDF eno1=$MBDF"; exit 1; }
[ "$(hostname)" = m4-metal-small-ash-1 ] || { echo "REFUSING: run this on ash-1 (got $(hostname))"; exit 1; }
pgrep -x teraplane >/dev/null && { echo "REFUSING: a teraplane daemon is already running here"; exit 1; }
for b in teraplane teractl; do [ -x "$BIN/$b" ] || { echo "REFUSING: $BIN/$b missing"; exit 1; }; done
ip route show | grep -q '198\.18\.1[35][14]\.' && { echo "REFUSING: ash-1 already has routes in the test prefixes"; exit 1; }
ok "ash-1 eno2 is $BDF ($(ethtool -i $IF | awk '/^driver/{print $2}')), management eno1 is $MBDF"
snap1() { ip -o link show $IF | awk '{print $3, "mtu", $5}'; ip -4 -br addr show | grep -E '^vlan\.' ; ip route show | grep -E 'vlan\.|blackhole'; }
snapr() { echo "ip -4 -br addr show | grep -E '^vlan\\.'; ip route show | grep -E '198\\.18\\.1[35][14]\\.'; true"; }
SNAP1=$(snap1); SNAP2=$(a2 "$(snapr)"); SNAP3=$(a3 "$(snapr)")
echo "    ash-1 before: $(echo "$SNAP1" | tr '\n' ';')"
echo "    ash-2 before: $(echo "$SNAP2" | tr '\n' ';')"
echo "    ash-3 before: $(echo "$SNAP3" | tr '\n' ';')"
echo "    binary: $(stat -c '%y' $TP | cut -c1-19) sha256 $(sha256sum $TP | cut -c1-12) $(go version -m $TP 2>/dev/null | awk '/vcs.revision/{print $2, substr($3,1,8)}')"

stop_daemon() {
    [ -n "$DPID" ] || return 0
    if [ "$(cat /proc/$DPID/comm 2>/dev/null)" = teraplane ]; then
        kill "$DPID" 2>/dev/null
        for _ in $(seq 50); do [ -d /proc/$DPID ] || break; sleep 0.2; done
        [ -d /proc/$DPID ] && kill -9 "$DPID" 2>/dev/null
    fi
    DPID=
}
rkill() { echo "for f in $D/*.pid; do [ -f \$f ] && kill \$(cat \$f) 2>/dev/null; done; true"; }
cleanup() {
    sec "cleanup"
    stop_daemon
    ip route del blackhole $N1 2>/dev/null; ip route del blackhole $N2 2>/dev/null
    a2 "$(rkill); ip route del $N2 2>/dev/null; ip addr del $H2/24 dev vlan.2131 2>/dev/null; rm -rf $D; true"
    a3 "$(rkill); ip route del $N1 2>/dev/null; ip addr del $H3/24 dev vlan.2154 2>/dev/null; rm -rf $D; true"
    [ "$(snap1)" = "$SNAP1" ] && ok "ash-1 is as it was" || bad "ash-1 changed: $(snap1 | tr '\n' ';')"
    [ "$(a2 "$(snapr)")" = "$SNAP2" ] && ok "ash-2 is as it was" || bad "ash-2 changed: $(a2 "$(snapr)" | tr '\n' ';')"
    [ "$(a3 "$(snapr)")" = "$SNAP3" ] && ok "ash-3 is as it was" || bad "ash-3 changed: $(a3 "$(snapr)" | tr '\n' ';')"
    for h in a2 a3; do echo "    $h: $($h "wg show wg0 latest-handshakes 2>/dev/null | awk '{print \"wg0 handshake age\", systime()-\$2, \"s\"}'")"; done
    echo; echo "RESULT: $pass passed, $fail failed"
}
trap cleanup EXIT

sec "1. stage the hosts"
mkdir -p $D; rm -f $SOCK
ip route add blackhole $N1; ip route add blackhole $N2
ip route get $H3 2>&1 | grep -q blackhole || ip route get $H3 2>&1 | grep -q 'Invalid argument' \
    && ok "ash-1 kernel will not forward its copies (blackhole $N1 $N2)" || { bad "ash-1 would still route $H3: $(ip route get $H3 2>&1)"; exit 1; }
# rr.py: one connection, 64-byte request and reply, as fast as the path allows.
cat > $D/rr.py <<'PY'
import socket, sys, time
if sys.argv[1] == "server":
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[2], int(sys.argv[3]))); s.listen(8)
    while True:
        c, _ = s.accept(); c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while True:
                b = c.recv(64)
                if not b: break
                c.sendall(b)
        except OSError:
            pass
        c.close()
else:
    c = socket.socket(); c.bind((sys.argv[2], 0)); c.connect((sys.argv[3], int(sys.argv[4])))
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    end = time.time() + float(sys.argv[5]); lat = []; m = b"x" * 64
    while time.time() < end:
        t = time.perf_counter(); c.sendall(m); n = 0
        while n < 64: n += len(c.recv(64 - n))
        lat.append(time.perf_counter() - t)
    lat.sort(); d = float(sys.argv[5])
    print("%.0f req/s  p50 %.3f ms  p99 %.3f ms" % (len(lat) / d, lat[len(lat) // 2] * 1e3, lat[int(len(lat) * .99)] * 1e3))
PY
a2 "mkdir -p $D/www"; a3 "mkdir -p $D/www"
$SCP $D/rr.py "$ASH2:$D/rr.py"; $SCP $D/rr.py "$ASH3:$D/rr.py"
a2 "ip addr add $H2/24 dev vlan.2131; ip route replace $N2 via $G1 dev vlan.2131
    head -c 200M /dev/urandom > $D/www/blob; sha256sum $D/www/blob | cut -c1-16 > $D/blob.sha
    cd $D/www; setsid python3 -m http.server 8391 --bind $H2 >/dev/null 2>&1 < /dev/null & echo \$! > $D/http.pid; sleep 1; true"
a3 "ip link show vlan.2154 >/dev/null || exit 1
    ip addr add $H3/24 dev vlan.2154; ip route replace $N1 via $G2 dev vlan.2154
    head -c 200M /dev/urandom > $D/www/blob; sha256sum $D/www/blob | cut -c1-16 > $D/blob.sha
    cd $D/www; setsid python3 -m http.server 8391 --bind $H3 >/dev/null 2>&1 < /dev/null & echo \$! > $D/http.pid
    setsid python3 $D/rr.py server $H3 8392 >/dev/null 2>&1 < /dev/null & echo \$! > $D/rr.pid
    setsid iperf3 -s -B $H3 -p 5391 >/dev/null 2>&1 < /dev/null & echo \$! > $D/iperf.pid
    setsid iperf3 -s -B $H3 -p 5392 >/dev/null 2>&1 < /dev/null & echo \$! > $D/iperf2.pid; sleep 1; true"
a2 "ip -4 -br addr show vlan.2131" | grep -q "$H2/24" && ok "ash-2: $H2 on vlan.2131, $N2 via $G1" || { bad "ash-2 setup"; exit 1; }
a3 "ip -4 -br addr show vlan.2154" | grep -q "$H3/24" && ok "ash-3: $H3 on vlan.2154, $N1 via $G2" || { bad "ash-3 setup"; exit 1; }
SHA2=$(a2 "cat $D/blob.sha"); SHA3=$(a3 "cat $D/blob.sha")

cat > $CONF <<CONF
system { hostname x550-ll; }
interfaces {
    $IF {
        driver afpacket;
        vlan 2131 { address $G1/24; }
        vlan 2154 { address $G2/24; }
    }
}
CONF

csum() { echo "$(a2 "nstat -az TcpInCsumErrors UdpInCsumErrors IpInHdrErrors | awk 'NR>1{printf \"%s=%d \", \$1, \$2}'") | $(a3 "nstat -az TcpInCsumErrors UdpInCsumErrors IpInHdrErrors | awk 'NR>1{printf \"%s=%d \", \$1, \$2}'")"; }
# ipf <args>: one iperf3 run from ash-2 to ash-3, printed as "<received Gbit/s> <sender Gbit/s> <retransmits or lost %>"
ipf() { a2 "iperf3 -c $H3 -B $H2 -p 5391 -J $*" | python3 -c "
import json,sys
try:
    e=json.load(sys.stdin)['end']
    s=e.get('sum', {})
    if 'lost_percent' in s:
        r=e.get('sum_received', s)
        print('%.2f %.2f %.1f' % (r['bits_per_second']/1e9, e.get('sum_sent', s)['bits_per_second']/1e9, r.get('lost_percent', s['lost_percent'])))
    else:
        print('%.2f %.2f %d' % (e['sum_received']['bits_per_second']/1e9, e['sum_sent']['bits_per_second']/1e9, e['sum_sent'].get('retransmits', -1)))
except Exception as x:
    print('ERR ERR ERR')   # iperf3 gave up: a connection that never opened has no end section
"; }
rtt() { awk -F'[/ ]' '/^rtt/{print $8}'; }   # the avg of ping's summary
med() { sort -n | awk '{a[NR]=$1} END{print a[int((NR+1)/2)]}'; }

run_arm() { # run_arm <label> <env>
    local L=$1 E=$2 before after
    sec "$L: start Teraplane on ash-1 $IF (driver afpacket) env=[$E]"
    rm -rf $D/state; mkdir -p $D/state; rm -f $SOCK
    env $E setsid $TP -config $CONF -socket $SOCK -state-dir $D/state > $D/$L.log 2>&1 < /dev/null &
    DPID=$!
    for _ in $(seq 30); do $TC status >/dev/null 2>&1 && break; sleep 0.5; done
    [ "$(cat /proc/$DPID/comm 2>/dev/null)" = teraplane ] && $TC status >/dev/null 2>&1 || { bad "$L: daemon did not come up"; tail -8 $D/$L.log | sed 's/^/    /'; stop_daemon; return; }
    ok "$L: $($TC status | head -1)"
    local mode; mode=$(ss -0 -H -e -i -p 2>/dev/null | awk -v pid="pid=$DPID," '/^p_raw/{keep=($0 ~ ":'$IF' " && index($0, pid))} keep && /ver:/{print $1, $2}' | sort | uniq -c | awk '{$1=$1; printf "%s; ", $0}')
    echo "    sockets on $IF: $mode"
    if [ "$L" = lowlat ]; then
        echo "$mode" | grep -q 'ver:1 cpy_thresh:1' && ok "$L: the receive socket is the low-latency ring (ver:1 cpy_thresh:1)" || bad "$L: no ver:1 cpy_thresh:1 socket on $IF"
        grep 'afpacket low-latency receive' $D/$L.log | sed 's/^.*msg=/    log: /' | cut -c1-220
    else
        echo "$mode" | grep -q 'ver:2' && ! echo "$mode" | grep -q 'ver:1' && ok "$L: the receive socket is the block ring (ver:2)" || bad "$L: unexpected ring on $IF"
    fi
    a2 "for i in 1 2 3 4 5 6 7 8; do ping -c1 -W1 -I $H2 $H3 >/dev/null 2>&1 && break; sleep 1; done; ping -c3 -i0.2 -W1 -I $H2 $H3 >/dev/null" \
        && ok "$L: ash-2 reaches ash-3 through Teraplane" || { bad "$L: ash-2 cannot reach ash-3"; $TC show interfaces 2>&1 | head -12 | sed 's/^/    /'; stop_daemon; return; }
    echo "    gateway neighbour on ash-2: $(a2 "ip neigh show $G1 dev vlan.2131") (ash-1 $IF is $(cat /sys/class/net/$IF/address))"
    before=$(csum)
    # HOLD=<file>: stop here, with the arm up, for as long as the file exists.
    if [ -n "${HOLD:-}" ] && [ -e "$HOLD" ]; then
        echo "    holding with the $L arm up until $HOLD is removed (daemon pid $DPID, log $D/$L.log)"
        while [ -e "$HOLD" ]; do sleep 1; done
    fi

    local pgw pth
    pgw=$(a2 "ping -c300 -i0.01 -q -I $H2 $G1" | rtt); pth=$(a2 "ping -c300 -i0.01 -q -I $H2 $H3" | rtt)
    echo "    ping ash-2 -> gateway: ${pgw} ms avg;  ash-2 -> ash-3 through the router: ${pth} ms avg (300 pings each)"
    local loss; loss=$(a2 "ping -c300 -i0.01 -q -I $H2 $H3" | grep -oE '[0-9.]+% packet loss')
    [ "$loss" = "0% packet loss" ] && ok "$L: 300 pings, none lost" || bad "$L: ping loss $loss"
    local rr; rr=$(a2 "python3 $D/rr.py client $H2 $H3 8392 5"); echo "    request/response, one connection: $rr"
    local t1 t1r t4 u0 u2 x
    t1=$(ipf -t 8); t1r=$(ipf -t 8 -R); t4=$(ipf -t 8 -P 4)
    echo "    tcp 1 stream: $(echo $t1 | awk '{print $1" Gbit/s, "$3" retransmits"}');  reverse: $(echo $t1r | awk '{print $1" Gbit/s, "$3" retransmits"}');  4 streams: $(echo $t4 | awk '{print $1" Gbit/s, "$3" retransmits"}')"
    # Bulk TCP is the traffic receive offload turns into super-frames. A router
    # that mishandles those moves one segment per retransmit timer: near zero.
    local w
    for w in "1 stream:$t1" "reverse:$t1r" "4 streams:$t4"; do
        gt "$(echo "${w#*:}" | awk '{print ($1+0)}')" 1 && ok "$L: bulk TCP, ${w%%:*}: over 1 Gbit/s" || bad "$L: bulk TCP, ${w%%:*}: ${w#*:} (received Gbit/s, sent Gbit/s, retransmits)"
    done
    u0=$(for _ in 1 2 3 4 5; do ipf -u -b 0 -l 1400 -t 5 | awk '{print $1}'; done | med)
    x=$(for _ in 1 2 3 4 5; do ipf -u -b 2G -l 1400 -t 5; done); u2=$(echo "$x" | awk '{print $1}' | med)
    echo "    udp 1400 B, median of 5: unlimited sender $u0 Gbit/s received;  2 Gbit/s offered $u2 Gbit/s received, lost $(echo "$x" | awk '{print $3}' | med)%"
    # A ping that shares the port with a stream: the hold's cost, or the block ring's millisecond.
    a2 "setsid iperf3 -c $H3 -B $H2 -p 5392 -u -b 1500M -l 1400 -t 10 >/dev/null 2>&1 < /dev/null & sleep 2; ping -c300 -i0.02 -q -I $H2 $H3" > $D/pu.txt
    local pu; pu=$(rtt < $D/pu.txt); echo "    ping under a 1.5 Gbit/s UDP stream on the same ports: ${pu} ms avg, $(grep -oE '[0-9.]+% packet loss' $D/pu.txt)"
    sleep 4
    local g3 g2
    g3=$(a2 "curl -s --max-time 60 --interface $H2 http://$H3:8391/blob | sha256sum | cut -c1-16"); g2=$(a3 "curl -s --max-time 60 --interface $H3 http://$H2:8391/blob | sha256sum | cut -c1-16")
    [ "$g3" = "$SHA3" ] && ok "$L: 200 MB ash-3 -> ash-2 arrives identical ($g3)" || bad "$L: 200 MB ash-3 -> ash-2: got $g3 want $SHA3"
    [ "$g2" = "$SHA2" ] && ok "$L: 200 MB ash-2 -> ash-3 arrives identical ($g2)" || bad "$L: 200 MB ash-2 -> ash-3: got $g2 want $SHA2"
    after=$(csum)
    [ "$before" = "$after" ] && ok "$L: no checksum or header error counted on either host ($after)" || bad "$L: error counters moved: $before -> $after"
    $TC show interfaces 2>&1 | head -8 | sed 's/^/    /'
    local ctr bf
    if ctr=$($TC show counters 2>&1); then
        bf=$(echo "$ctr" | grep -E 'gso-bad-frame|gso drop bad-frame' | grep -oE '[0-9]+' | tail -1)
        [ "${bf:-0}" = 0 ] && ok "$L: no super-frame dropped as a bad frame" || bad "$L: $bf super-frames dropped as gso-bad-frame"
        echo "$ctr" | grep -iE 'gso|drop' | sed 's/^/    /' | head -12
    else
        bad "$L: show counters failed: $ctr"
    fi
    stop_daemon
    grep -ci "panic" $D/$L.log | grep -q '^0$' && ok "$L: no panic in the daemon log" || bad "$L: panics in $D/$L.log"
    grep -E 'pktio (receive mix|loss)|copy_mismatch' $D/$L.log | sed -E 's/^.*msg=/    log: /' | cut -c1-330
    grep -q 'did not match their ring slot' $D/$L.log && bad "$L: the ring and the socket queue disagreed (copy_mismatch)" || ok "$L: no ring/socket mismatch reported"
    if [ "$L" = lowlat ]; then
        local sc; sc=$(grep 'pktio receive mix' $D/$L.log | grep -oE 'socket_copies=[0-9]+' | cut -d= -f2 | head -1)
        [ "${sc:-0}" -gt 0 ] && ok "$L: $sc packets too big for a ring slot came through the socket queue (the transfers above are among them)" || bad "$L: no packet took the socket-queue path (socket_copies=${sc:-absent})"
    fi
    eval "R_${L}_pth=${pth:-0}; R_${L}_pgw=${pgw:-0}; R_${L}_t1=$(echo $t1 | awk '{print ($1+0)}'); R_${L}_u0=${u0:-0}; R_${L}_pu=${pu:-0}"
    cp $D/$L.log "${KEEP:-/tmp}/x550ll-$L.log" 2>/dev/null
}

[ "$MODE" = block ] || [ "$MODE" = all ] && run_arm block "TERAPLANE_AFPACKET_LOW_LATENCY=0"
[ "$MODE" = lowlat ]  || [ "$MODE" = all ] && run_arm lowlat "TERAPLANE_NOOP=1 ${EXTRA_ENV:-}" # nothing set: the default must be this ring

if [ "$MODE" = all ] && [ -n "${R_block_pth:-}" ] && [ -n "${R_lowlat_pth:-}" ]; then
    sec "compare"
    echo "    through-router ping   $R_block_pth -> $R_lowlat_pth ms"
    echo "    gateway ping          $R_block_pgw -> $R_lowlat_pgw ms"
    echo "    tcp 1 stream          $R_block_t1 -> $R_lowlat_t1 Gbit/s"
    echo "    udp unlimited rx      $R_block_u0 -> $R_lowlat_u0 Gbit/s"
    echo "    ping under a stream   $R_block_pu -> $R_lowlat_pu ms"
    gt "$R_block_pth" "$R_lowlat_pth" && gt 0.5 "$R_lowlat_pth" && ok "ping through the router is faster and under 0.5 ms" || bad "ping: $R_block_pth -> $R_lowlat_pth ms"
    gt "$R_lowlat_t1" "$(awk -v a="$R_block_t1" 'BEGIN{print a*0.9}')" && ok "bulk TCP within 10% of the block ring or better" || bad "bulk TCP fell: $R_block_t1 -> $R_lowlat_t1 Gbit/s"
    gt "$R_lowlat_u0" "$(awk -v a="$R_block_u0" 'BEGIN{print a*0.9}')" && ok "UDP flood within 10% of the block ring or better" || bad "UDP flood fell: $R_block_u0 -> $R_lowlat_u0 Gbit/s"
fi
