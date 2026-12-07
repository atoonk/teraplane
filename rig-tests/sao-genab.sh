#!/usr/bin/env bash
# The generator A/B: why `teractl traffic gen -backend afxdp` offers 38 Mpps
# today where the August CGNAT harness logged ~96 from the same command shape.
#
# The DUT runs NOTHING. This measures the GENERATOR, so the number of record is
# sao-2's own tx_packets_phy over a window timed on sao-2, with the DUT's
# rx_packets_phy as an independent second witness (the DUT's kernel drops every
# frame; the phy counter still counts them) and teractl's own printed rate as a
# third. Disagreement is reported, never averaged.
#
# Arms are binaries and flags, interleaved rather than blocked, so a drift in
# the box cannot masquerade as an arm difference:
#   head          HEAD, go-afxdp v0.12.0, auto-affinity ON  (the 38 Mpps case)
#   head -affinity=false                                    (the hypothesis)
#   aug           tree at 12a025c, go-afxdp v0.8.0          (no affinity code)
#
# Usage: PEER=ubuntu@... DUT=ubuntu@... SSH="sshpass -e ssh -o ..." \
#        [ARMS="A B C D E F"] [QLADDER="8 16 24 32"] [PASSES=3] [WIN=10] \
#        [EV=/path] bash rig-tests/sao-genab.sh
#
# NEVER touches eno1: management on both boxes.
set -u
DUT=${DUT:?set DUT}; PEER=${PEER:?set PEER}
SSH=${SSH:-ssh}
NIC=${NIC:-eno2}; VLAN=${VLAN:-2043}
WIN=${WIN:-10}; PASSES=${PASSES:-3}; SIZE=${SIZE:-64}; FLOWS=${FLOWS:-12288}
QUEUES=${QUEUES:-16}
ARMS=${ARMS:-"A C E B D"}
QLADDER=${QLADDER:-}
EV=${EV:-/tmp/qa-genab}
case "$NIC" in eno1|*eno1*) echo "REFUSED: names management" >&2; exit 2;; esac
mkdir -p "$EV"
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }

DMAC=$(dut "cat /sys/class/net/$NIC/address" | tr -d '\r\n')
case "$DMAC" in ??:??:??:??:??:??) : ;; *) echo "could not read the DUT MAC: '$DMAC'" >&2; exit 1;; esac

# The generator-side window, staged on the peer. Same discipline as sao-win.sh:
# match counters by NAME (mlx5 prints tx before rx), time the window locally,
# and treat a negative delta as a discard rather than clamping it. Also prints
# how many logical CPUs were busy, which is the signature that separates
# "sixteen pinned CPUs at 100%" from "the scheduler spread it".
peer "cat > /tmp/genwin.sh" <<'WIN'
set -u
DUR=${1:-10}; NIC=${2:-eno2}
n() { ethtool -S "$NIC" | tr -d ' ' | awk -F: '
        $1=="tx_packets_phy"{tx=$2} $1=="tx_bytes_phy"{tb=$2} $1=="tx_errors_phy"{te=$2}
        END{print tx+0, tb+0, te+0}'; }
c() { awk '/^cpu[0-9]/{idle=$5+$6; t=0; for(i=2;i<=NF;i++) t+=$i; print $1, t, idle}' /proc/stat; }
T0=$(date +%s.%N); A0=$(n); C0=$(c)
sleep "$DUR"
T1=$(date +%s.%N); A1=$(n); C1=$(c)
python3 - "$T0" "$T1" "$A0" "$A1" <<PY
import sys
t = float(sys.argv[2]) - float(sys.argv[1])
a = [int(x) for x in sys.argv[3].split()]
b = [int(x) for x in sys.argv[4].split()]
tx, tb, te = [y - x for x, y in zip(a, b)]
if tx < 0 or tb < 0:
    print("COUNTER-RESET discard-and-rerun"); raise SystemExit(1)
pp = tb / tx if tx else 0.0
c0 = """$C0""".split("\n"); c1 = """$C1""".split("\n")
busy = []
for l0, l1 in zip(c0, c1):
    f0, f1 = l0.split(), l1.split()
    if len(f0) != 3 or len(f1) != 3: continue
    dt = int(f1[1]) - int(f0[1]); di = int(f1[2]) - int(f0[2])
    if dt > 0: busy.append((f0[0], 100.0 * (dt - di) / dt))
hot = [f"{n}:{p:.0f}" for n, p in busy if p >= 50]
tot = sum(p for _, p in busy) / 100.0
print(f"window={t:.2f}s offered={tx/t/1e6:.2f} txB/pkt={pp:.1f} "
      f"gbps={tx*(pp+20)*8/t/1e9:.2f} tx_err={te} cores={tot:.1f} "
      f"hotcpus={len(hot)} [{' '.join(hot[:52])}]")
if tx / t / 1e6 > 148.9:
    print("IMPOSSIBLE-RATE: the instrument is wrong, not the generator"); raise SystemExit(2)
PY
WIN

# One arm = one binary + one flag set. Everything else is fixed.
arm() { # <label> <binary> <extra-flags> <queues>
    local label=$1 bin=$2 extra=$3 q=$4
    echo "== $label: $(basename "$bin") queues=$q flags='$extra' size=${SIZE}B"
    local p
    for p in $(seq 1 "$PASSES"); do
        # /tmp/gen.log may be owned by another user, and Ubuntu's
        # fs.protected_regular blocks root from redirecting into it: the launch
        # then fails silently and the PREVIOUS run's log reads like a success.
        peer "sudo pkill -9 -x $(basename "$bin") 2>/dev/null
              for i in \$(seq 1 20); do pgrep -x $(basename "$bin") >/dev/null || break; sleep 0.5; done
              sudo rm -f /tmp/gen.log
              sudo sh -c 'setsid $bin traffic gen $NIC -backend afxdp -queues $q $extra \
                  -vlan $VLAN -dst-mac $DMAC -dst-ip 203.0.113.5 -src-ip 10.0.0.1 \
                  -flows $FLOWS -size $SIZE -duration $((WIN + 22))s > /tmp/gen.log 2>&1 < /dev/null &'" >/dev/null 2>&1
        sleep 11   # XDP attach bounces the link (up to ~10s) before a frame moves
        if ! peer "pgrep -xc $(basename "$bin")" 2>/dev/null | grep -qE '^[1-9]'; then
            echo "  pass$p GENERATOR-NOT-RUNNING: $(peer 'sudo tail -3 /tmp/gen.log' 2>/dev/null | tr '\n' ' ')"
            continue
        fi
        local g d
        g=$(peer "bash /tmp/genwin.sh $WIN $NIC")            # what left sao-2
        d=$(dut  "bash /tmp/m6/win.sh 3 $NIC" 2>/dev/null)   # what reached sao-3
        local arrived; arrived=$(echo "$d" | grep -o 'offered=[0-9.]*' | cut -d= -f2)
        echo "  pass$p $g arrived_at_dut=${arrived:-?}"
        echo "$label pass$p $g arrived_at_dut=${arrived:-?}" >> "$EV/results.txt"
        sleep 3
        peer "sudo tail -2 /tmp/gen.log" 2>/dev/null | sed 's/^/    gen: /'
        peer "sudo pkill -9 -x $(basename "$bin") 2>/dev/null; true" >/dev/null 2>&1
        sleep 2
    done
    peer "sudo ip link set dev $NIC xdp off 2>/dev/null; true" >/dev/null 2>&1
}

H=${HEADBIN:-/tmp/m6/teractl.head}; A=${AUGBIN:-/tmp/m6/teractl.aug}
for a in $ARMS; do
    case "$a" in
        A) arm "A-head-affinity-on"    "$H" ""                            "$QUEUES";;
        B) arm "B-head-affinity-on-zc" "$H" "-zerocopy"                   "$QUEUES";;
        C) arm "C-head-affinity-off"   "$H" "-affinity=false"             "$QUEUES";;
        P) arm "P-fix-default"         "$H" ""                            "$QUEUES";;
        Q) arm "Q-fix-affinity-on"     "$H" "-affinity"                   "$QUEUES";;
        D) arm "D-head-affinity-off-zc" "$H" "-affinity=false -zerocopy"  "$QUEUES";;
        E) arm "E-aug-v0.8.0"          "$A" ""                            "$QUEUES";;
        F) arm "F-aug-v0.8.0-zc"       "$A" "-zerocopy"                   "$QUEUES";;
        *) echo "unknown arm $a" >&2;;
    esac
done
for q in $QLADDER; do
    arm "G-default-q$q"     "$H" ""            "$q"
    arm "G-affinity-on-q$q" "$H" "-affinity"   "$q"
done

echo "== teardown"
peer "sudo pkill -9 -x teractl.head 2>/dev/null; sudo pkill -9 -x teractl.aug 2>/dev/null
      sudo ip link set dev $NIC xdp off 2>/dev/null
      echo procs=\$(pgrep -xc teractl.head)+\$(pgrep -xc teractl.aug) xdp=\$(ip -d link show $NIC | grep -c xdp)" 2>/dev/null
echo "results in $EV/results.txt"
