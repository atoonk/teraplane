#!/usr/bin/env bash
# Forwarding throughput on the São Paulo pair: one arm per invocation.
#
# Shape A (the shape docs/RESULTS-MLX5.md and RESULTS-DPDK.md used, so the
# numbers are comparable): sao-2 blasts 64-byte tagged frames at ~148 Mpps,
# the DUT routes them to a next hop NOBODY OWNS, and the measurement of record
# is the DUT's own ethtool -S phy counters over a window timed on the DUT
# (rig-tests/sao-win.sh, staged as /tmp/m6/win.sh).
#
# Usage: DUT=... PEER=... SSH="sshpass -e ssh -o ..." BIN=/tmp/m6/teraplane.perf \
#        RC=/tmp/m6/teractl.qa DRIVER=mlx5 QUEUES=16 [SIZE=64] [FLOWS=1024] \
#        [GENQ=8] [WIN=10] [PASSES=3] [EXTRA='<config stanzas>'] [LABEL=name] \
#        bash rig-tests/sao-perf.sh
#
# NEVER touches eno1: management on both boxes.
set -u
DUT=${DUT:?set DUT}; PEER=${PEER:?set PEER}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.perf}; RC=${RC:-/tmp/m6/teractl.qa}
DRIVER=${DRIVER:-mlx5}; QUEUES=${QUEUES:-16}; SIZE=${SIZE:-64}
FLOWS=${FLOWS:-1024}; GENQ=${GENQ:-8}; WIN=${WIN:-10}; PASSES=${PASSES:-3}; PPS=${PPS:-0}
VLAN=${VLAN:-2043}; DIP=${DIP:-192.168.43.1}
EXTRA=${EXTRA:-}; VLANEXTRA=${VLANEXTRA:-}; IFEXTRA=${IFEXTRA:-}
LABEL=${LABEL:-$DRIVER-q$QUEUES-${SIZE}B}
EV=${EV:-/tmp/qa-perf}
SOCK=/tmp/pf.sock; CONF=/tmp/pf.conf; LOG=/tmp/pf.log
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
mkdir -p "$EV"
case "$EXTRA$VLANEXTRA$IFEXTRA${ROUTING:-}${IFACES:-}$DRIVER" in *eno1*) echo "REFUSED: names management" >&2; exit 2;; esac

DMAC=$(dut "cat /sys/class/net/eno2/address" | tr -d '\r\n')

# The next hop is a MAC nobody owns: the DUT's egress cannot feed the
# generator's receive path, so the offered rate is never starved by our own
# output. Same reason RESULTS-MLX5.md used a black-holed next hop.
ROUTING=${ROUTING:-"routing {
    table main { route 203.0.113.0/24 { next-hop 192.168.43.9; } }
    neighbor 192.168.43.9 02:00:00:00:00:01;
}"}
IFACES=${IFACES:-}
conf=$(cat <<CONF
system { hostname perfdut; }
interfaces {
    eno2 { driver $DRIVER; queues $QUEUES; $IFEXTRA
        vlan $VLAN { address $DIP/24; $VLANEXTRA }
    }
$IFACES
}
$ROUTING
$EXTRA
CONF
)
printf '%s\n' "$conf" > "$EV/$LABEL.conf"

echo "== $LABEL: driver=$DRIVER queues=$QUEUES size=${SIZE}B flows=$FLOWS genq=$GENQ"

# AF_XDP binds one socket per worker and narrows the NIC; the proven order is
# -X, -L, -X (ethtool prints its refusal on stderr and still exits 0).
if [ "$DRIVER" = afxdp ] || [ "$DRIVER" = afpacket ]; then
    dut "sudo ethtool -X eno2 equal $QUEUES >/dev/null 2>&1
         sudo ethtool -L eno2 combined $QUEUES >/dev/null 2>&1
         sudo ethtool -X eno2 equal $QUEUES >/dev/null 2>&1; sleep 6; true" >/dev/null 2>&1
fi
# GRO merges arriving segments into super-frames the dataplane cannot forward.
dut "sudo ethtool -K eno2 gro off lro off >/dev/null 2>&1; true" >/dev/null 2>&1

dut "sudo pkill -9 -x teraplane.perf 2>/dev/null; sudo pkill -9 -x teraplane.qa 2>/dev/null
     for i in \$(seq 1 60); do pgrep -x teraplane.perf >/dev/null || pgrep -x teraplane.qa >/dev/null || break; sleep 0.5; done
     sudo rm -f $SOCK; sudo ip link set dev eno2 xdp off 2>/dev/null
     sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
printf '%s\n' "$conf" | dut "sudo tee $CONF >/dev/null"
dut "sudo sh -c 'setsid $BIN -config $CONF -socket $SOCK -state-dir \"\" -log-level warn > $LOG 2>&1 < /dev/null &'" >/dev/null 2>&1
up=$(dut "for i in \$(seq 1 120); do [ -S $SOCK ] && break; sleep 0.5; done
     if [ ! -S $SOCK ] || ! pgrep -f 'teraplane[.a-z]* -config /tmp/pf[.]conf' >/dev/null; then
         echo \"DAEMON-FAILED: \$(sudo tail -3 $LOG | tr '\\n' ' ')\"; exit 1; fi
     sleep 4; echo UP")
case "$up" in *UP*) : ;; *) echo "  $up"; exit 1;; esac
n=$(dut "pgrep -c -x teraplane.perf; pgrep -c -x teraplane.qa" 2>/dev/null | paste -sd+ | bc 2>/dev/null)
[ "${n:-1}" -le 1 ] || { echo "  REFUSING TO MEASURE: $n teraplane processes are running; another one owns the NIC"; exit 1; }
# Prove the backend is the one we asked for, not a fallback.
if [ "$DRIVER" = afxdp ]; then
    dut "ip -d link show eno2 | grep -c xdp" | grep -q "^0" && { echo "  no XDP program: not on AF_XDP"; exit 1; }
else
    dut "sudo grep -a -o 'backend=$DRIVER' $LOG | head -1" | grep -q "$DRIVER" || echo "  (warning: no backend=$DRIVER line in the log)"
fi

for p in $(seq 1 "$PASSES"); do
    # One detached blast per pass, long enough to cover warm-up + window.
    # sudo sh -c around the WHOLE thing: the redirect must be opened as root.
    # /tmp/blast.log is root-owned from the first run, so a plain `sudo cmd >
    # /tmp/blast.log` is the login user's redirect, fails with EACCES, starts
    # nothing -- and leaves the PREVIOUS run's log in place, which reads exactly
    # like a generator that ran.
    peer "sudo pkill -9 -x pio-blast 2>/dev/null; sleep 1
          sudo sh -c 'setsid /tmp/pio-blast -i eno2 -dst-mac $DMAC -vlan $VLAN \
              -dst-ip 203.0.113.5 -flows $FLOWS -queues $GENQ -size $SIZE -pps $PPS \
              -duration $((WIN + 25))s > /tmp/blast.log 2>&1 < /dev/null &'" >/dev/null 2>&1
    sleep 12   # warm-up: let the generator reach its steady rate
    if ! peer "pgrep -xc pio-blast" 2>/dev/null | grep -qE '^[1-9]'; then
        echo "  pass$p GENERATOR-NOT-RUNNING $(peer 'sudo tail -2 /tmp/blast.log' 2>/dev/null | tr '\n' ' ')"
        continue
    fi
    r=$(dut "bash /tmp/m6/win.sh $WIN eno2")
    echo "  pass$p $r"
    echo "$LABEL pass$p $r" >> "$EV/results.txt"
    peer "sudo pkill -9 -x pio-blast 2>/dev/null; true" >/dev/null 2>&1
    sleep 2
done

dut "sudo $RC -socket $SOCK show counters 2>/dev/null | grep -viE 'panic +0' | grep -iE 'panic|error' | head -3" > "$EV/$LABEL.counters" 2>&1
dut "sudo pkill -9 -f 'teraplane[.a-z]* -config /tmp/pf[.]conf' 2>/dev/null; sudo ip link del eno2.$VLAN 2>/dev/null; true" >/dev/null 2>&1
