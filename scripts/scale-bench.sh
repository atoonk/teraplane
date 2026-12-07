#!/usr/bin/env bash
# scale-bench.sh — Stage C: pps scaling from 1..4 RX queues on the 10G rig.
#
#   ash-3: AF_XDP generator (2 TX queues, ~line rate 64B)
#   ash-1: router under test — teraplane (-io afxdp -queues N) or kernel forwarding
#   ash-2: AF_XDP sink (4 queues, counts everything, kernel stack bypassed)
#
# Four measurement points per run:
#   generated      sender self-report (tx ring accepted)
#   router_rx      ash-1 NIC rx_packets delta (wire -> router NIC)
#   router_fwd     teraplane: router's own forwarded counter / kernel: NIC tx delta
#   delivered      ash-2 xdpsink count (+ its nic_missed for sink health)
#
# CPU layout on ash-1 (6C/12T; SMT pairs 0-6,1-7,...,5-11):
#   workers  -> cores 1,2,3,4      (teraplane phases)
#   IRQs     -> cores 5,11,0,6     (queue 0..3; kernel phases: forwarding
#                                   runs IN softirq on these cores)
# Requires: root, tailscaled-afxdp stopped, peers configured (wire-bench).
set -e
cd "$(dirname "$0")/.."

DUR=${DUR:-12}
BIN=${BIN:-/tmp/teraplane-wire}
OUT=${OUT:-/tmp/teraplane-scale}
PHASES="${PHASES:-teraplane kernel}"
QUEUES="${QUEUES:-1 2 3 4}"
PKTSIZES="${PKTSIZES:-64 256 1400}"
IRQCORES=(5 11 0 6)

# The two peer hosts of the three-box lab, by management address. With SSHPASS set, ssh
# logs in with that password; without it, with your keys.
: "${ASH2:?set ASH2 to the management address of the second lab host}"
: "${ASH3:?set ASH3 to the management address of the third lab host}"
SSH2="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH2"
SSH3="${SSHPASS:+sshpass -e }ssh -o StrictHostKeyChecking=no root@$ASH3"
ASH1MAC=$(cat /sys/class/net/eno2/address)
ASH2MAC=$($SSH2 cat /sys/class/net/vlan.2131/address)
ASH3MAC=$($SSH3 cat /sys/class/net/vlan.2131/address)

mkdir -p "$BIN" "$OUT"
go build -o "$BIN/" ./examples/router

RPID=""
cleanup() {
    [ -n "$RPID" ] && kill -INT $RPID 2>/dev/null || true
    $SSH3 "systemctl stop tera-sender" 2>/dev/null || true
    $SSH2 "systemctl stop tera-sink" 2>/dev/null || true
}
trap cleanup EXIT

set_queues() { # $1 = N rx channels on eno2, IRQ affinity spread
    ethtool -X eno2 equal $1 2>/dev/null || true
    ethtool -L eno2 combined $1
    sleep 8
    # ixgbe TxRx interrupts are named eno2-TxRx-<q>. Affinity is a mask
    # write; irqbalance is inactive on these boxes so it sticks.
    local q=0
    for irq in $(awk '/eno2-TxRx-/{sub(":","",$1); print $1}' /proc/interrupts); do
        printf '%x' $((1 << ${IRQCORES[$q]})) > /proc/irq/$irq/smp_affinity 2>/dev/null || true
        q=$((q+1))
    done
    # wait for carrier after the channel-change blip
    for i in $(seq 20); do [ "$(cat /sys/class/net/eno2/carrier 2>/dev/null)" = 1 ] && break; sleep 1; done
    sleep 2
}

sender_on() { # $1 pktsize
    $SSH3 "systemctl stop tera-sender 2>/dev/null; systemd-run --collect --unit=tera-sender -p CPUAffinity='2 3' /tmp/tera-sender -iface eno2 -io afxdp -queues 2 -vlan 2131 -duration 30m -routes 1 -flows 4096 -packet-size $1 -dst-mac $ASH1MAC" >/dev/null 2>&1
    sleep 14
}
sender_off() {
    $SSH3 "systemctl stop tera-sender" 2>/dev/null || true
    $SSH3 'for i in $(seq 20); do [ "$(cat /sys/class/net/eno2/carrier)" = 1 ] && exit 0; sleep 1; done' || true
    sleep 2
}

# sink runs for the whole session (its attach blips ash-2 once)
sink_on() {
    $SSH2 "systemctl stop tera-sink 2>/dev/null; systemd-run --collect --unit=tera-sink -p CPUAffinity='1 2 3 4' /tmp/teraplane-xdpsink -iface eno2 -queues 4 -interval 0 -duration 0" >/dev/null 2>&1
    sleep 14
}

# MAC-level counters (rx_pkts_nic/tx_pkts_nic) count every wire frame
# regardless of XDP/XSK; rx_missed_errors = frames the wire delivered but
# the RX rings couldn't take (= that hop falling behind the offered load).
ash1_sample() { ethtool -S eno2 | awk '/^ *rx_pkts_nic:|^ *tx_pkts_nic:|^ *rx_missed_errors:/{printf "%s ", $2}'; }
ash2_sample() { $SSH2 "ethtool -S eno2 | awk '/^ *rx_pkts_nic:|^ *rx_missed_errors:/{printf \"%s \", \$2}'"; }

measure() { # $1 phase $2 nq $3 pktsize $4 rep
    read -r a2rx0 a2miss0 <<< "$(ash2_sample)"
    read -r a1rx0 a1tx0 a1miss0 <<< "$(ash1_sample)"
    mpstat -P ALL $DUR 1 > "$OUT/mp.tmp" &
    local MP=$!
    sleep $DUR
    read -r a1rx1 a1tx1 a1miss1 <<< "$(ash1_sample)"
    read -r a2rx1 a2miss1 <<< "$(ash2_sample)"
    wait $MP
    local busy percore
    busy=$(awk '/Average/ && $2 ~ /^[0-9]+$/ {b += (100-$NF)/100} END {printf "%.2f", b}' "$OUT/mp.tmp")
    percore=$(awk '/Average/ && $2 ~ /^[0-9]+$/ && (100-$NF)>15 {printf "%s:%.0f%% ", $2, 100-$NF}' "$OUT/mp.tmp")
    python3 -c "
offered=(${a1rx1}-${a1rx0})/${DUR}/1e6           # wire frames reaching router NIC (MAC)
rmiss=(${a1miss1}-${a1miss0})/${DUR}/1e6          # router NIC ring overflow
fwd=(${a1tx1}-${a1tx0})/${DUR}/1e6                # wire frames router transmitted (MAC)
dl=(${a2rx1}-${a2rx0})/${DUR}/1e6                 # wire frames reaching sink NIC (MAC)
smiss=(${a2miss1}-${a2miss0})/${DUR}/1e6          # sink NIC ring overflow
loss=100*(1-fwd/offered) if offered>0 else 0
print(f'$1,$2,$3,$4,{offered:.3f},{rmiss:.3f},{fwd:.3f},{dl:.3f},{smiss:.3f},{loss:.1f},${busy},{fwd/${busy} if ${busy}>0 else 0:.3f},\"${percore}\"')"
}

start_teraplane() { # $1 nq
    # static -neigh entries: dynamic ARP converges only via queue 0 under
    # RSS (non-IP frames hash there), so multi-queue benchmarks pin the
    # next-hop MACs statically (docs/DESIGN-ARP.md)
    taskset -c 1-4 "$BIN/router" -io afxdp -xdp-zerocopy -queues $1 \
        -worker-cores 1,2,3,4 \
        -port eno2@2131,10.1.0.1,10.2.0.1,10.3.0.1 \
        -route 10.2.0.0/16,10.2.0.2 \
        -route 10.3.0.0/16,10.3.0.2 \
        -route 1.0.0.0/16,10.2.0.2 \
        -neigh 10.2.0.2,$ASH2MAC \
        -neigh 10.3.0.2,$ASH3MAC \
        -duration 30m > "$OUT/router-teraplane-$1q.log" 2>&1 &
    RPID=$!
    sleep 15
}
stop_teraplane() { kill -INT $RPID 2>/dev/null; wait $RPID 2>/dev/null || true; RPID=""; }

kernel_on() {
    # Docker sets FORWARD policy DROP on these boxes: accept our test path.
    # NOTRACK = best-case kernel (no per-flow conntrack; our dataplane
    # doesn't track flows either).
    iptables -I FORWARD 1 -i vlan.2131 -o vlan.2131 -j ACCEPT 2>/dev/null || true
    iptables -t raw -I PREROUTING 1 -i vlan.2131 -j NOTRACK 2>/dev/null || true
    ip addr replace 10.1.0.1/16 dev vlan.2131 2>/dev/null || true
    ip addr replace 10.2.0.1/16 dev vlan.2131 2>/dev/null || true # both /16s via one L3 iface
    sysctl -qw net.ipv4.ip_forward=1
    sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.vlan/2131.rp_filter=0 2>/dev/null || true
    sysctl -qw net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.vlan/2131.send_redirects=0 2>/dev/null || true
    ip route replace 10.0.0.0/16 dev vlan.2131 2>/dev/null || true # generator src range
    ip route replace 1.0.0.0/16 via 10.2.0.2
    ip route replace 10.3.0.0/16 dev vlan.2131 2>/dev/null || true
    ip neigh replace 10.2.0.2 lladdr $ASH2MAC dev vlan.2131 nud permanent
    ip neigh replace 10.3.0.2 lladdr $ASH3MAC dev vlan.2131 nud permanent
    ip neigh replace 1.0.0.1 lladdr $ASH2MAC dev vlan.2131 nud permanent 2>/dev/null || true
}
kernel_off() {
    iptables -D FORWARD -i vlan.2131 -o vlan.2131 -j ACCEPT 2>/dev/null || true
    iptables -t raw -D PREROUTING -i vlan.2131 -j NOTRACK 2>/dev/null || true
    ip route del 1.0.0.0/16 2>/dev/null || true
    ip addr del 10.1.0.1/16 dev vlan.2131 2>/dev/null || true
    ip addr del 10.2.0.1/16 dev vlan.2131 2>/dev/null || true
    sysctl -qw net.ipv4.ip_forward=0
}

echo "phase,queues,pktsize,rep,offered_mpps,router_missed_mpps,forwarded_mpps,delivered_wire_mpps,sink_missed_mpps,router_loss_pct,busy_cores,fwd_mpps_per_busy_core,hot_cores"
sink_on
for nq in $QUEUES; do
    set_queues $nq
    for phase in $PHASES; do
        case $phase in
        teraplane)   start_teraplane $nq ;;
        kernel) kernel_on ;;
        esac
        for ps in $PKTSIZES; do
            sender_on $ps
            for rep in 1 2; do measure $phase $nq $ps $rep; done
            sender_off
        done
        case $phase in
        teraplane)   stop_teraplane ;;
        kernel) kernel_off ;;
        esac
    done
done
$SSH2 "systemctl stop tera-sink" 2>/dev/null || true