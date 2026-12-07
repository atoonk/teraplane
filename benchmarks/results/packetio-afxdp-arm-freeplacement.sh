#!/usr/bin/env bash
# abc-arm.sh — one forwarding arm of the packetio A/B/C campaign. Runs ON sao-1.
#
#   sudo ./abc-arm.sh <label> <teraplane-binary> <queues> "<cores>" [warm] [window]
#
# Starts teraplane forwarding on eno2 VLAN 2043 (route 203.0.113.0/24 to a next
# hop nobody owns, 02:00:00:00:00:01), measures an 8s window inside the run
# with the port's own counters as truth and whole-machine CPU including
# softirq, then stops teraplane with SIGINT (clean close restores channels, NAPI
# tuning and the mpwqe flag) and verifies the restoration happened.
#
# Method follows packetio's docs/benchmarks practice: warm before the first
# snapshot so setup is not charged to the rate; kill only after the closing
# snapshot; refuse arithmetic over a counter that went backwards; refuse to
# start over a leftover process.
set -u
LABEL=$1; BIN=$2; QUEUES=$3; CORES=$4; WARM=${5:-14}; WINDOW=${6:-8}
# CORES="-" omits the cores stanza entirely, so go-afxdp places workers on
# the cores its interrupts live on -- what the repo 100G rigs do.
IFACE=eno2
RUN=/tmp/abc; mkdir -p $RUN

# --- gates ------------------------------------------------------------------
if pgrep -x teraplane >/dev/null; then
    echo "$LABEL: SKIPPED, a previous teraplane is still alive"; exit 1
fi

read_nic() { ethtool -S $IFACE | awk '
    /tx_packets_phy:/ {tp=$2} /rx_packets_phy:/ {rp=$2}
    /rx_discards_phy:/ {rd=$2} /rx_out_of_buffer:/ {ob=$2}
    END {print tp+0, rp+0, rd+0, ob+0}'; }
# whole machine, busy + softirq split; USER_HZ read properly
HZ=$(getconf CLK_TCK)
read_cpu() { awk '/^cpu[0-9]/ {b+=$2+$3+$4+$7+$8+$9; s+=$8} END {print b, s}' /proc/stat; }
mpwqe() { ethtool --show-priv-flags $IFACE 2>/dev/null | awk '/xdp_tx_mpwqe/ {print $3}'; }

# --- NIC narrowing ----------------------------------------------------------
# teraplane's own reconcile cannot shrink the channel count while the RSS
# indirection table still names a higher queue (SCHANNELS returns EINVAL on
# this 48-queue CX6), so narrow here with the -X / -L / -X dance from
# packetio's benchmark practice; teraplane then finds the NIC already matching.
# Never hide ethtool's stderr — the failure mode is stderr with exit 0.
# Only reconfigure when the width actually differs: an ethtool -L zeroes the
# port counters and the mlx5 reinit can land late, which corrupted several
# 16-queue arms. Skipping the no-op keeps the counters continuous.
CUR=$(ethtool -l $IFACE | awk '/Combined/{v=$2} END{print v}')
if [ "$CUR" != "$QUEUES" ]; then
    ethtool -X $IFACE equal $QUEUES 2>&1
    ethtool -L $IFACE combined $QUEUES 2>&1
    ethtool -X $IFACE equal $QUEUES 2>&1
    sleep 12
else
    echo "$LABEL channels already $QUEUES, left alone"
fi
echo "$LABEL channels: $(ethtool -l $IFACE | tail -2 | tr '\n' ' ')"

# --- config -----------------------------------------------------------------
# kernel VLAN iface must not fight teraplane for the address
ip link del $IFACE.2043 2>/dev/null || true
CORELINE=""
[ "$CORES" != "-" ] && CORELINE="        cores [ $CORES ];"
cat > $RUN/dut.conf <<CONF
system { hostname abcdut; }
interfaces {
    $IFACE {
        driver afxdp; queues $QUEUES; zerocopy;
$CORELINE
        vlan 2043 { address 10.43.0.1/24; }
    }
}
routing {
    table main { route 203.0.113.0/24 { next-hop 10.43.0.9; } }
    neighbor 10.43.0.9 02:00:00:00:00:01;
}
CONF

# --- run --------------------------------------------------------------------
setsid $BIN -config $RUN/dut.conf -socket $RUN/dut.sock -state-dir "" \
    -log-level warn > $RUN/$LABEL.log 2>&1 < /dev/null &
PID=$!
sleep "$WARM"
if ! kill -0 $PID 2>/dev/null; then
    echo "$LABEL: FAILED, teraplane died during warm-up (see $RUN/$LABEL.log)"; exit 1
fi

read -r TP0 RP0 RD0 OB0 <<< "$(read_nic)"
read -r C0 S0 <<< "$(read_cpu)"
T0=$(date +%s.%N)
FLAG_MID=$(mpwqe)
sleep "$WINDOW"
T1=$(date +%s.%N)
read -r C1 S1 <<< "$(read_cpu)"
read -r TP1 RP1 RD1 OB1 <<< "$(read_nic)"

# stop AFTER the closing snapshot; SIGINT so deferred restoration runs
kill -INT $PID 2>/dev/null
for _ in $(seq 1 150); do kill -0 $PID 2>/dev/null || break; sleep 0.1; done
if kill -0 $PID 2>/dev/null; then kill -KILL $PID; sleep 1; fi
sleep 3
CHAN_AFTER=$(ethtool -l $IFACE | awk '/Combined/{v=$2} END{print v}')
FLAG_AFTER=$(mpwqe)
# restore the full channel width (the harness narrowed, so the harness
# restores; growing needs -L before -X)
RESTORED=ok
if [ "$CHAN_AFTER" != 48 ] && [ "$QUEUES" != 48 ]; then
    ethtool -L $IFACE combined 48 2>&1; ethtool -X $IFACE equal 48 2>&1
    sleep 4; RESTORED=restored
fi
if [ "$FLAG_AFTER" != on ]; then
    ethtool --set-priv-flags $IFACE xdp_tx_mpwqe on 2>&1; RESTORED=FORCED-FLAG
fi

awk -v l="$LABEL" -v q="$QUEUES" -v tp0=$TP0 -v tp1=$TP1 -v rp0=$RP0 -v rp1=$RP1 \
    -v rd0=$RD0 -v rd1=$RD1 -v ob0=$OB0 -v ob1=$OB1 \
    -v c0=$C0 -v c1=$C1 -v s0=$S0 -v s1=$S1 -v hz=$HZ -v t0=$T0 -v t1=$T1 \
    -v fm="$FLAG_MID" -v fa="$FLAG_AFTER" -v ca="$CHAN_AFTER" -v rest="$RESTORED" 'BEGIN {
    el = t1 - t0
    if ((tp1-tp0) < 0 || (rp1-rp0) < 0 || (rd1-rd0) < 0 || (ob1-ob0) < 0) {
        printf "%-14s INVALID: a port counter reset mid-window\n", l; exit
    }
    fwd = (tp1-tp0)/el/1e6
    off = (rp1-rp0)/el/1e6
    cores = (c1-c0)/hz/el
    sirq  = (s1-s0)/hz/el
    printf "%-14s q=%d fwd=%.2f Mpps offered=%.1f cores=%.1f sirq=%.1f mpwqe_mid=%s after=%s/%s %s\n",
        l, q, fwd, off, cores, sirq, fm, fa, ca, rest
}'
