#!/usr/bin/env bash
# sao-win.sh <seconds> [nic] — the measurement window, run ON the DUT.
#
# Every throughput number in the QA campaign comes from this and nothing else.
# It exists because every other way of taking the measurement has produced a
# wrong number at least once on this rig:
#
#   * Sampling either side of an ssh round trip stretches or shrinks the window
#     and reports rates above line rate. This times its own window locally.
#   * `ethtool -S` on mlx5 prints tx_packets_phy BEFORE rx_packets_phy, so a
#     positional parse silently swaps offered and forwarded. This matches by
#     name.
#   * /sys/class/net/*/statistics reads ZERO under AF_XDP zero-copy: the frames
#     never traverse the netdev. Only the hardware _phy counters are truth.
#   * `ethtool -L` zeroes the port counters, and an mlx5 reinit can land after
#     the settle, so a delta can come out negative. That is a discard-and-rerun,
#     never a clamp.
#   * A 68-byte frame caps at 142.05 Mpps and would silently explain a "low"
#     64-byte result, so the bytes-per-packet actually on the wire are printed.
#
# Usage on the DUT:  bash /tmp/m6/win.sh 10 eno2
set -u
DUR=${1:-10}; NIC=${2:-eno2}

n() {
    ethtool -S "$NIC" | tr -d ' ' | awk -F: '
        $1=="rx_packets_phy"   {rx=$2} $1=="tx_packets_phy"   {tx=$2}
        $1=="rx_bytes_phy"     {rb=$2} $1=="tx_bytes_phy"     {tb=$2}
        $1=="rx_discards_phy"  {d=$2}  $1=="rx_out_of_buffer" {o=$2}
        $1=="tx_pause_ctrl_phy"{tp=$2} $1=="rx_pause_ctrl_phy"{rp=$2}
        $1=="tx_errors_phy"    {te=$2}
        END{print rx+0, tx+0, rb+0, tb+0, d+0, o+0, tp+0, rp+0, te+0}'
}
# Whole-machine CPU: AF_XDP has a real kernel half that process CPU hides.
c() { awk '/^cpu /{idle=$5+$6; t=0; for(i=2;i<=NF;i++) t+=$i; print t, idle}' /proc/stat; }
# Daemon RSS in MB, by pattern rather than by exec name (the binary is renamed
# per arm, and a name with a digit is invisible to some of the rig harnesses).
r() {
    local total=0 pid
    for pid in $(pgrep -f 'teraplane[.a-z]* -config' 2>/dev/null); do
        local kb; kb=$(awk '/^VmRSS:/{print $2}' "/proc/$pid/status" 2>/dev/null)
        total=$((total + ${kb:-0}))
    done
    echo $((total / 1024))
}

T0=$(date +%s.%N); A0=$(n); C0=$(c); R0=$(r)
sleep "$DUR"
T1=$(date +%s.%N); A1=$(n); C1=$(c); R1=$(r)

python3 - "$T0" "$T1" "$A0" "$A1" "$C0" "$C1" "$R0" "$R1" <<'PY'
import sys
t0, t1 = float(sys.argv[1]), float(sys.argv[2])
t = t1 - t0
a = [int(x) for x in sys.argv[3].split()]
b = [int(x) for x in sys.argv[4].split()]
d = [y - x for x, y in zip(a, b)]
if min(d) < 0:
    print("COUNTER-RESET discard-and-rerun")
    raise SystemExit(1)
c0, i0 = [int(x) for x in sys.argv[5].split()]
c1, i1 = [int(x) for x in sys.argv[6].split()]
busy = (c1 - c0) - (i1 - i0)
cpu = 100.0 * busy / (c1 - c0) if c1 > c0 else 0.0
rx, tx, rb, tb, disc, oob, txp, rxp, txe = d
rxpp = rb / rx if rx else 0.0
txpp = tb / tx if tx else 0.0
# Wire rate includes the 20 bytes of preamble + inter-frame gap the counters omit.
gbps = tx * (txpp + 20) * 8 / t / 1e9 if tx else 0.0
print(f"window={t:.2f}s offered={rx/t/1e6:.2f} forwarded={tx/t/1e6:.2f} "
      f"missed={(disc+oob)/t/1e6:.2f} rxB/pkt={rxpp:.1f} txB/pkt={txpp:.1f} "
      f"cpu={cpu:.1f}% cores={cpu*48/100:.1f} gbps={gbps:.2f} "
      f"pause_tx={txp} pause_rx={rxp} tx_err={txe} rss={sys.argv[8]}MB")
if rx / t / 1e6 > 148.9 or tx / t / 1e6 > 148.9:
    print("IMPOSSIBLE-RATE above 64B line rate on 100G: the instrument is wrong, not the router")
    raise SystemExit(2)
PY
