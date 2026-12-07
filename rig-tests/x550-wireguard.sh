#!/usr/bin/env bash
# Static WireGuard (driver wireguard) on the Ashburn X550 trio, real NICs only.
# No network namespaces anywhere: each role is its own physical machine and
# every packet crosses the X550 ports and the switch.
#
#   ash-2 LAN host          ash-1 Teraplane gateway (this box)      ash-3 far site
#   vlan.2154 198.18.154.2 --VLAN 2154-- eno2 ==WireGuard/VLAN 2131== vlan.2131 198.18.131.3
#                                     198.18.154.1 / 198.18.131.1     kernel WireGuard "wgtp"
#                                     wg0 10.90.0.1                    10.90.0.2, net 10.91.0.0/24
#
# ash-2 -> 10.91.0.1 is encrypted by Teraplane (TX fast path), decrypted by
# the kernel; the reply is encrypted by the kernel and decrypted by Teraplane
# (RX fast path). So one ping exercises both inline paths against the
# reference implementation, over the real wire.
#
# Only eno2 is touched, on every box. eno1 is management and is never named
# except to prove it is a different PCI function. The live kernel WireGuard
# mesh between ash-2 and ash-3 (port 51821) is never touched: this uses port
# 51830, its own device (wgtp) and its own subnets.
#
# Usage: ASH2=root@host ASH3=root@host BIN=dir bash rig-tests/x550-wireguard.sh [afxdp|dpdk|all]
#   BIN holds teraplane + teractl built with DPDK=1 (make build DPDK=1).
set -u
ASH2=${ASH2:?}; ASH3=${ASH3:?}; BIN=${BIN:?}; MODE=${1:-all}
SSH="ssh -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR"
IF=eno2; MGMT=eno1; PORT=51830
D=/root/tpd/x550wg; SOCK=$D/api.sock; CONF=$D/wg.conf
TP=$BIN/teraplane; TC="$BIN/teractl -socket $SOCK"
pass=0; fail=0
ok()  { echo -e "  \033[1;32mPASS\033[0m $*"; pass=$((pass+1)); }
bad() { echo -e "  \033[1;31mFAIL\033[0m $*"; fail=$((fail+1)); }
sec() { echo -e "\n\033[1;36m== $* ==\033[0m"; }
a2()  { timeout 120 $SSH "$ASH2" "$@"; }
a3()  { timeout 120 $SSH "$ASH3" "$@"; }

sec "0. safety"
BDF=$(basename "$(readlink -f /sys/class/net/$IF/device)"); MBDF=$(basename "$(readlink -f /sys/class/net/$MGMT/device)")
[ -n "$BDF" ] && [ "$BDF" != "$MBDF" ] || { echo "REFUSING: eno2=$BDF eno1=$MBDF"; exit 1; }
ok "ash-1 eno2 is $BDF, management eno1 is $MBDF"
[ "$(hostname)" = m4-metal-small-ash-1 ] || { echo "REFUSING: run this on ash-1 (got $(hostname))"; exit 1; }
pgrep -af 'tera[p]lane -config' >/dev/null && { echo "REFUSING: a teraplane daemon is already running here"; exit 1; }
# Snapshot ash-1's eno2 kernel VLANs: a vfio bind deletes them, cleanup restores them.
SNAP_2131=$(ip -4 -br addr show vlan.2131 2>/dev/null | awk '{for(i=3;i<=NF;i++) print $i}' | tr '\n' ' ')
SNAP_2154=$(ip -4 -br addr show vlan.2154 2>/dev/null | awk '{for(i=3;i<=NF;i++) print $i}' | tr '\n' ' ')
SNAP_RT=$(ip route show dev vlan.2154 2>/dev/null | grep ' via ')
echo "    snapshot: vlan.2131=$SNAP_2131 vlan.2154=$SNAP_2154 routes=[$SNAP_RT]"

sec "1. keys and far-site setup (ash-3: kernel WireGuard, real vlan.2131)"
mkdir -p $D; rm -f $SOCK
TK=$(wg genkey); TPUB=$(echo "$TK" | wg pubkey)
KK=$(wg genkey); KPUB=$(echo "$KK" | wg pubkey)
# The kernel key goes to the far side through stdin, never on a command line.
echo "$KK" | a3 "umask 077; mkdir -p $D; cat > $D/wgtp.key"
a3 "ip link del wgtp 2>/dev/null; ip link del wgtpnet 2>/dev/null
    ip addr replace 198.18.131.3/24 dev vlan.2131
    ip link add wgtp type wireguard
    wg set wgtp listen-port $PORT private-key $D/wgtp.key \
       peer $TPUB endpoint 198.18.131.1:$PORT allowed-ips 10.90.0.1/32,198.18.154.0/24 persistent-keepalive 25
    ip addr add 10.90.0.2/30 dev wgtp; ip link set wgtp up
    ip link add wgtpnet type dummy; ip addr add 10.91.0.1/24 dev wgtpnet; ip link set wgtpnet up
    ip route replace 198.18.154.0/24 dev wgtp; true"
# The far side's NIC keeps 512 receive descriptors by default and the kernel
# refills them from softirq; at 5 Gbit/s of ciphertext on one queue it ran
# out (rx_no_dma_resources +1011 in one iperf run), which is the PEER losing
# packets, not Teraplane. Widen it for the run and put it back after.
PEER_RX=$(a3 "ethtool -g $IF | awk '/^Current/{c=1} c && /^RX:/{print \$2; exit}'")
a3 "ethtool -G $IF rx 4096 >/dev/null 2>&1; true"
echo "    ash-3 eno2 rx ring: $PEER_RX -> $(a3 "ethtool -g $IF | awk '/^Current/{c=1} c && /^RX:/{print \$2; exit}'") for the run"
a3 "wg show wgtp listen-port" | grep -q "^$PORT$" && ok "ash-3: kernel WireGuard wgtp listening on $PORT, network 10.91.0.0/24 behind it" \
    || bad "ash-3: wgtp not up: $(a3 'wg show wgtp' 2>&1 | head -3)"

sec "2. LAN host setup (ash-2: real vlan.2154 on eno2)"
a2 "ip link show vlan.2154 >/dev/null 2>&1 || ip link add link $IF name vlan.2154 type vlan id 2154
    ip addr replace 198.18.154.2/24 dev vlan.2154; ip link set vlan.2154 up
    ip route replace 10.91.0.0/24 via 198.18.154.1 dev vlan.2154
    ip route replace 10.90.0.0/30 via 198.18.154.1 dev vlan.2154; true"
a2 "ip -br addr show vlan.2154" | grep -q 198.18.154.2 && ok "ash-2: vlan.2154 198.18.154.2, routes to the far site via ash-1" \
    || bad "ash-2: vlan.2154 not set up"

# write_conf <driver block>
write_conf() {
    cat > $CONF <<CONF
system { hostname x550-wg; }
interfaces {
    $IF {
        $1
        vlan 2131 { address 198.18.131.1/24; }
        vlan 2154 { address 198.18.154.1/24; }
    }
    wg0 {
        driver wireguard;
        wireguard {
            private-key $TK;
            listen-port $PORT;
            listen-address 198.18.131.1;
            peer ash3 {
                public-key $KPUB;
                endpoint 198.18.131.3:$PORT;
                allowed-ips [ 10.90.0.2/32 10.91.0.0/24 ];
                persistent-keepalive 25;
            }
        }
        address 10.90.0.1/30;
    }
}
routing { table main { route 10.91.0.0/24 { tunnel wg0; } } }
CONF
}

stop_daemon() { pkill -f 'tera[p]lane -config' 2>/dev/null; sleep 2; }

# wgjson <field>: one field of the wg0 state.
wgjson() { $TC -json show wireguard 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin); d=d.get('interfaces',[]) if isinstance(d,dict) else d
w=[x for x in d if x.get('interface')=='wg0']; print(w[0].get('$1',0) if w else 'NA')"; }

# run_arm <label> <driver block> <wait>
run_arm() {
    local L=$1 blk=$2 wait=$3
    sec "$L: start Teraplane on ash-1 eno2"
    write_conf "$blk"
    stop_daemon; rm -rf $D/state; mkdir -p $D/state; rm -f $SOCK
    setsid $TP -config $CONF -socket $SOCK -state-dir $D/state > $D/$L.log 2>&1 < /dev/null &
    sleep "$wait"
    if ! $TC status >/dev/null 2>&1; then bad "$L: daemon did not come up"; tail -8 $D/$L.log | sed 's/^/    /'; stop_daemon; return; fi
    ok "$L: $($TC status | head -1)"
    grep -q 'wireguard: node up' $D/$L.log && ok "$L: wireguard node up ($(grep -o 'wg_fastpath=[a-z]* wg_tx_fastpath=[a-z]*' $D/$L.log | head -1))" \
        || bad "$L: no 'wireguard: node up' in the log"

    sec "$L: handshake and tunnel addresses"
    # The far site initiates on its first packet; pings retry until the handshake lands.
    R=$(a3 "for i in 1 2 3 4 5 6 7 8 9 10; do ping -c1 -W1 10.90.0.1 >/dev/null 2>&1 && break; sleep 1; done; ping -c5 -i0.2 -W1 10.90.0.1 | tail -2 | head -1")
    echo "$R" | grep -q ' 0% packet loss' && ok "$L: ash-3 -> Teraplane tunnel address 10.90.0.1: $R" || bad "$L: ash-3 -> 10.90.0.1: $R"
    HS=$($TC show wireguard | grep -E '^\s+ash3 ' | awk '{print $3,$4}')
    case "$HS" in never*|"") bad "$L: show wireguard handshake: '$HS'";; *) ok "$L: show wireguard: handshake $HS";; esac

    sec "$L: routed traffic across the tunnel (ash-2 -> ash-1 -> wire -> ash-3)"
    R=$(a2 "ping -c20 -i0.1 -W1 10.91.0.1 | tail -2 | head -1")
    echo "$R" | grep -q ' 0% packet loss' && ok "$L: ash-2 -> 10.91.0.1 behind the far site: $R" || bad "$L: ash-2 -> 10.91.0.1: $R"
    R=$(a2 "ping -c5 -i0.2 -W1 10.90.0.2 | tail -2 | head -1")
    echo "$R" | grep -q ' 0% packet loss' && ok "$L: ash-2 -> far tunnel address 10.90.0.2: $R" || bad "$L: ash-2 -> 10.90.0.2: $R"
    R=$($TC ping 10.91.0.1 | tail -1)
    echo "$R" | grep -q ' 0% loss' && ok "$L: router-originated ping through the tunnel: $R" || bad "$L: teractl ping 10.91.0.1: $R"

    sec "$L: what is on the wire (captured on ash-3's real vlan.2131)"
    a3 "rm -f $D/cap.txt; setsid timeout 8 tcpdump -lni vlan.2131 -c 40 'host 198.18.131.1' > $D/cap.txt 2>/dev/null < /dev/null & sleep 1"
    a2 "ping -c10 -i0.1 -W1 10.91.0.1 >/dev/null"; sleep 2
    CAP=$(a3 "cat $D/cap.txt")
    N_UDP=$(echo "$CAP" | grep -c "198.18.131.1.$PORT > 198.18.131.3.$PORT: UDP")
    N_PLAIN=$(echo "$CAP" | grep -cE '198\.18\.154\.2|10\.91\.0\.1|ICMP')
    [ "$N_UDP" -gt 0 ] && [ "$N_PLAIN" -eq 0 ] && ok "$L: $N_UDP encrypted UDP/$PORT datagrams from Teraplane, 0 plaintext packets" \
        || bad "$L: capture: udp=$N_UDP plaintext=$N_PLAIN; $(echo "$CAP" | head -4)"

    sec "$L: the new fork's inline fast paths carried it"
    DEC=$(wgjson fastPathDecrypted); ENC=$(wgjson txFastPathEncrypted)
    REP=$(wgjson fastPathReplayed); FAIL=$(wgjson fastPathFailed); UNA=$(wgjson fastPathUnallowed)
    PUN=$(wgjson fastPathPunted); TPUN=$(wgjson txFastPathPunted)
    echo "    decrypted=$DEC punted=$PUN failed=$FAIL replayed=$REP unallowed=$UNA | encrypted=$ENC punted=$TPUN"
    [ "${DEC:-0}" -gt 0 ] 2>/dev/null && ok "$L: inline decrypt engaged: $DEC packets" || bad "$L: inline decrypt never engaged ($DEC)"
    [ "${ENC:-0}" -gt 0 ] 2>/dev/null && ok "$L: inline encrypt engaged: $ENC packets" || bad "$L: inline encrypt never engaged ($ENC)"
    [ "${REP:-0}" -eq 0 ] 2>/dev/null && [ "${FAIL:-0}" -eq 0 ] 2>/dev/null && ok "$L: zero replay and zero AEAD rejects" \
        || bad "$L: replayed=$REP failed=$FAIL (a replay count is loss, not noise)"

    sec "$L: throughput through the tunnel (iperf3 TCP, ash-2 <-> ash-3)"
    # Kill and launch in SEPARATE ssh calls: the launch line spells the server's
    # argv out, so a pkill in the same remote shell matches that shell and kills it.
    a3 "pkill -f 'iperf3 -s -B 10[.]91[.]0[.]1' 2>/dev/null; true"
    a3 "setsid nohup iperf3 -s -B 10.91.0.1 -p 5310 > $D/iperf-s.log 2>&1 < /dev/null & sleep 1; pgrep -f 'iperf3 -s -B 10[.]91[.]0[.]1' >/dev/null && echo server-up" | grep -q server-up || bad "$L: iperf3 server did not start on ash-3"
    # peer_stats: the far side's own loss counters, so a retransmit can be
    # blamed on the right box. UdpRcvbufErrors = the kernel WireGuard socket
    # overflowed; rx_missed_errors = its NIC dropped on a full ring.
    # Both end hosts' NIC receive-ring drops, so every retransmit can be
    # blamed on one box: Teraplane's own tx_dropped is in its shutdown log.
    nic_drops() { $1 "ethtool -S $IF | awk '/rx_no_dma_resources|rx_missed_errors/{gsub(\":\",\"\"); s+=\$2} END{print s+0}'"; }
    # reorder: the sender's own reordering detector (SACK), so a retransmit
    # that no drop counter anywhere explains can be told from loss.
    reorder() { $1 "nstat -az TcpExtTCPSACKReorder 2>/dev/null | awk 'NR>1{print \$2}'"; }
    wgdrops() { a3 "ip -s link show wgtp | awk '/RX:/{getline; d+=\$4} /TX:/{getline; d+=\$4} END{print d+0}'"; }
    # Teraplane's own port: txDrops from show interfaces, read while it runs.
    dut_txdrops() { $TC -json show interfaces 2>/dev/null | python3 -c "import json,sys
d=json.load(sys.stdin); d=d.get('interfaces',d) if isinstance(d,dict) else d
print(sum(i.get('txDrops',0) for i in d if i.get('name','').startswith('$IF')))"; }
    for dir in "" "-R"; do
        BD=$(dut_txdrops)
        B3=$(nic_drops a3); B2=$(nic_drops a2); BW=$(wgdrops)
        if [ -z "$dir" ]; then BR=$(reorder a2); else BR=$(reorder a3); fi
        J=$(a2 "iperf3 -c 10.91.0.1 -p 5310 -t 8 -P 4 $dir -J 2>&1")
        A3=$(nic_drops a3); A2=$(nic_drops a2); AW=$(wgdrops)
        if [ -z "$dir" ]; then AR=$(reorder a2); else AR=$(reorder a3); fi
        AD=$(dut_txdrops)
        echo "    during this run: Teraplane eno2 tx-drops +$((AD-BD)); NIC rx-ring drops ash-3 +$((A3-B3)) ash-2 +$((A2-B2)); kernel wgtp drops +$((AW-BW)); TCP reorder events at the sender +$((AR-BR))"
        G=$(echo "$J" | python3 -c "import json,sys
try:
  j=json.load(sys.stdin)
  if 'error' in j: print('ERR', j['error'])
  else:
    e=j['end']; print('%.2f Gbit/s, %d retransmits' % (e['sum_received']['bits_per_second']/1e9, e['sum_sent'].get('retransmits',0)))
except Exception as x: print('ERR', x)")
        case "$G" in ERR*) bad "$L: iperf3 ${dir:-forward}: $G";; *) ok "$L: iperf3 ${dir:-forward} (4 streams): $G";; esac
    done
    a3 "pkill -f 'iperf3 -s -B 10[.]91[.]0[.]1' 2>/dev/null; true"
    REP2=$(wgjson fastPathReplayed)
    [ "${REP2:-0}" -eq 0 ] 2>/dev/null && ok "$L: still zero replays after the iperf runs" || bad "$L: replayed=$REP2 after iperf"

    sec "$L: the far side agrees (kernel wg show)"
    a3 "wg show wgtp" | sed -n '/peer:/,$p' | grep -E 'endpoint|latest handshake|transfer' | sed 's/^/    /'
    a3 "wg show wgtp endpoints" | grep -q "198.18.131.1:$PORT" && ok "$L: kernel peer sees Teraplane at 198.18.131.1:$PORT" \
        || bad "$L: kernel endpoint: $(a3 'wg show wgtp endpoints')"
    $TC show wireguard | sed 's/^/    /'
    stop_daemon
}

if [ "$MODE" = afxdp ] || [ "$MODE" = all ]; then
    run_arm afxdp "driver afxdp; queues 4; zerocopy;" 8
fi

if [ "$MODE" = dpdk ] || [ "$MODE" = all ]; then
    sec "dpdk: bind eno2 to vfio-pci (ash-1)"
    modprobe vfio-pci; ip link set $IF down 2>/dev/null; dpdk-devbind.py --bind=vfio-pci $BDF
    [ -e /sys/class/net/$IF ] && bad "eno2 still has a netdev" || ok "eno2 on vfio-pci: no kernel netdev"
    run_arm dpdk "driver dpdk; queues 4; dpdk { device $BDF; }" 16
    dpdk-devbind.py --bind=ixgbe $BDF; sleep 3
    [ -e /sys/class/net/$IF ] && ok "eno2 back on ixgbe" || bad "eno2 did not come back on ixgbe"
fi

sec "cleanup"
stop_daemon
ip link set $IF up 2>/dev/null; ethtool -L $IF combined 12 2>/dev/null
ip link show vlan.2131 >/dev/null 2>&1 || ip link add link $IF name vlan.2131 type vlan id 2131
ip link show vlan.2154 >/dev/null 2>&1 || ip link add link $IF name vlan.2154 type vlan id 2154
for a in $SNAP_2131; do ip addr replace $a dev vlan.2131; done
for a in $SNAP_2154; do ip addr replace $a dev vlan.2154; done
ip link set vlan.2131 up; ip link set vlan.2154 up
echo "$SNAP_RT" | while read -r r; do [ -n "$r" ] && ip route replace $r dev vlan.2154 2>/dev/null; done
a3 "ip link del wgtp 2>/dev/null; ip link del wgtpnet 2>/dev/null; ip addr del 198.18.131.3/24 dev vlan.2131 2>/dev/null; rm -f $D/wgtp.key $D/cap.txt; ethtool -G $IF rx ${PEER_RX:-512} >/dev/null 2>&1; true"
a2 "ip link del vlan.2154 2>/dev/null; true"
echo "    ash-1: $(ip -4 -br addr show vlan.2131 | tr -s ' ') | $(ip -4 -br addr show vlan.2154 | tr -s ' ') | routes: $(ip route show dev vlan.2154 | grep -c via) | daemon: $(pgrep -f 'tera[p]lane -config' >/dev/null && echo RUNNING || echo none)"
echo "    ash-3: $(a3 'ip -br link show wgtp 2>&1 | head -1; wg show interfaces')"
echo "    ash-2: $(a2 'ip -br link show vlan.2154 2>&1 | head -1')"
echo; echo "PASS $pass  FAIL $fail"; [ $fail -eq 0 ]
