#!/usr/bin/env bash
# Reproduce the PUBLISHED CGNAT measurement on the current build, one arm per
# invocation, so the "did we regress?" question is answered apples-to-apples.
#
# Fidelity to docs/RESULTS-CGNAT-WIRE.md and benchmarks/cgnat/:
#   * router config is benchmarks/cgnat/lib.sh router_conf verbatim in shape --
#     afxdp, `queues N`, NO `cores` stanza, NO `zerocopy` keyword, VLAN in =
#     nat inside, VLAN out = nat outside.
#   * generator is `teractl traffic gen -backend afxdp -queues 16` with the
#     published -flows/-sport-scatter arithmetic, so sessions are distinct
#     SOURCE ADDRESSES (a real subscriber population), not one host's ports.
#     pio-blast cannot do this: its -flows walks source PORTS off one src-ip,
#     which is ONE subscriber and a different test.
#   * WARMUP 10s to fill the table, then a 15s window; the DUT's own phy
#     counters are the measurement of record (the published doc says the sink
#     must not be -- ours is retired anyway).
#
# The published rig had a third box as sink. It is gone. That costs nothing:
# egress is a VLAN the switch drops and TX is counted on the DUT before it.
#
# Usage: DUT=... PEER=... SSH="sshpass -e ssh -o ..." \
#        DRIVER=afxdp QUEUES=48 MODE=cgnat SESSIONS=12288 LABEL=... \
#        bash rig-tests/sao-natrepro.sh
#
# NEVER touches eno1: management on both boxes.
set -u
DUT=${DUT:?set DUT}; PEER=${PEER:?set PEER}
SSH=${SSH:-ssh}; BIN=${BIN:-/tmp/m6/teraplane.perf}; RC=${RC:-/tmp/m6/teractl.qa}
GENRC=${GENRC:-/tmp/m6/teractl.qa}
DRIVER=${DRIVER:-afxdp}; QUEUES=${QUEUES:-48}; MODE=${MODE:-cgnat}
SESSIONS=${SESSIONS:-12288}; SIZE=${SIZE:-64}
GENQ=${GENQ:-16}; WARMUP=${WARMUP:-10}; WIN=${WIN:-15}; PASSES=${PASSES:-2}
# GEN picks the load source, and they measure DIFFERENT things:
#   teractl -- the published harness's generator. Distinct source ADDRESSES, so
#     a real subscriber population, but it tops out at ~38 Mpps on this box,
#     which is BELOW the NAT ceilings we are trying to find. Use it for
#     cores/Mpps at a sub-ceiling offer, never for a ceiling.
#   blast   -- packetio's blast. Saturates at ~148 Mpps but its -flows walks
#     source PORTS off ONE src-ip, so the whole load is ONE subscriber. Use it
#     for ceilings, and say so.
GEN=${GEN:-teractl}
VLAN=${VLAN:-2043}; OUTVLAN=${OUTVLAN:-2044}
ZC=${ZC:-}                       # set ZC=1 to add the `zerocopy` keyword
CORES=${CORES:-}                 # set CORES=1 to add the published tuning `cores [...]`
LABEL=${LABEL:-$DRIVER-q$QUEUES-$MODE-$SESSIONS}
EV=${EV:-/tmp/qa-natrepro}
SOCK=/tmp/nr.sock; CONF=/tmp/nr.conf; LOG=/tmp/nr.log
dut()  { $SSH "$DUT"  "$@"; }
peer() { $SSH "$PEER" "$@"; }
mkdir -p "$EV"

DMAC=$(dut "cat /sys/class/net/eno2/address" | tr -d '\r\n')

# The published split_sessions arithmetic. The generator's flow index is a
# uint16 and per-flow source is base+flow, so the WHOLE generator shares one
# 65,536-address space; the source-port scatter is the axis that multiplies.
if [ "$SESSIONS" -le 65536 ]; then FLOWS=$SESSIONS; SCAT=1
else FLOWS=65536; SCAT=$(( (SESSIONS + 65535) / 65536 )); fi
WANT=$(( FLOWS * SCAT ))
BLASTFLOWS=$SESSIONS

case "$MODE" in
  plain) NATSEC=""; INTAG=""; OUTTAG="" ;;
  masq)  NATSEC="nat {
    max-sessions 2000000;
    masquerade sub { from 10.0.0.0/8; to 198.51.100.1; }
    timeouts { udp 300; icmp 60; tcp-established 7440; }
}"; INTAG="nat inside;"; OUTTAG="nat outside;" ;;
  cgnat) NATSEC="nat {
    max-sessions 2000000;
    pool public { prefix 198.51.100.0/24; }
    cgnat subs { from 10.0.0.0/8; pool public;
                 max-sessions-per-subscriber 200000; max-ports-per-subscriber 200000; }
    timeouts { udp 300; icmp 60; tcp-established 7440; }
}"; INTAG="nat inside;"; OUTTAG="nat outside;" ;;
  *) echo "unknown MODE=$MODE" >&2; exit 2 ;;
esac
[ -n "$ZC" ] && ZCKW="zerocopy;" || ZCKW=""
if [ -n "$CORES" ]; then
    CORESKW="cores [ $(seq 0 $((QUEUES-1)) | tr '\n' ' ') ];"
else CORESKW=""; fi

conf=$(cat <<CONF
system { hostname natrepro; }
interfaces {
    eno2 { driver $DRIVER; queues $QUEUES; $ZCKW $CORESKW
        vlan $VLAN    { address 192.168.43.1/24; $INTAG }
        vlan $OUTVLAN { address 192.168.44.1/24; $OUTTAG }
    }
}
routing {
    table main { route 203.0.113.0/24 { next-hop 192.168.44.9; } }
    neighbor 192.168.44.9 02:00:00:00:00:02;
}
$NATSEC
CONF
)
case "$conf" in *eno1*) echo "REFUSED: names management" >&2; exit 2;; esac
printf '%s\n' "$conf" > "$EV/$LABEL.conf"

echo "== $LABEL: driver=$DRIVER queues=$QUEUES mode=$MODE sessions=$WANT ($FLOWS addrs x $SCAT ports) size=${SIZE}B"

# AF_XDP binds one socket per worker: NIC channels MUST equal queues or RSS
# steers to a queue with no socket and the frames are dropped with no counter.
# Proven order is -X, -L, -X.
if [ "$DRIVER" = afxdp ]; then
    dut "sudo ethtool -X eno2 equal $QUEUES >/dev/null 2>&1
         sudo ethtool -L eno2 combined $QUEUES >/dev/null 2>&1
         sudo ethtool -X eno2 equal $QUEUES >/dev/null 2>&1; sleep 6; true" >/dev/null 2>&1
fi
dut "sudo ethtool -K eno2 gro off lro off >/dev/null 2>&1; true" >/dev/null 2>&1

dut "sudo pkill -9 -x teraplane.perf 2>/dev/null; sudo pkill -9 -x teraplane.qa 2>/dev/null
     for i in \$(seq 1 60); do pgrep -x teraplane.perf >/dev/null || pgrep -x teraplane.qa >/dev/null || break; sleep 0.5; done
     sudo rm -f $SOCK; sudo ip link set dev eno2 xdp off 2>/dev/null
     sudo ip link del eno2.$VLAN 2>/dev/null; sudo ip link del eno2.$OUTVLAN 2>/dev/null; true" >/dev/null 2>&1
printf '%s\n' "$conf" | dut "sudo tee $CONF >/dev/null"
dut "sudo sh -c 'setsid $BIN -config $CONF -socket $SOCK -state-dir \"\" -log-level warn > $LOG 2>&1 < /dev/null &'" >/dev/null 2>&1
up=$(dut "for i in \$(seq 1 180); do [ -S $SOCK ] && break; sleep 0.5; done
     if [ ! -S $SOCK ]; then echo \"DAEMON-FAILED: \$(sudo tail -3 $LOG | tr '\\n' ' ')\"; exit 1; fi
     sleep 4; echo UP")
case "$up" in *UP*) : ;; *) echo "  $up"; exit 1;; esac
n=$(dut "pgrep -c -x teraplane.perf" 2>/dev/null | tr -d '\r')
[ "${n:-1}" -le 1 ] || { echo "  REFUSING TO MEASURE: $n daemons own the NIC"; exit 1; }
# Say which datapath actually opened, so a silent copy-mode fallback cannot be
# reported as a zero-copy number.
zcline=$(dut "sudo grep -a -iE 'zero-?copy|copy mode|backend=' $LOG | head -3 | tr '\n' ' '")
echo "  datapath: ${zcline:-（no backend line）}"
# mlx5 needs a frame to fit 2048 minus headroom, so above 1792 AF_XDP falls back
# to COPY mode -- silently, unless the config says `zerocopy`. Copy mode costs
# more than half the rate on this box and every other witness still looks
# healthy: sessions exact, zero errors, store consistent, NIC missed ~0. That
# combination has now produced a wrong number twice, so it is a refusal.
if [ "$DRIVER" = afxdp ]; then
    ifmtu=$(dut "cat /sys/class/net/eno2/mtu" | tr -d '\r\n')
    if [ "${ifmtu:-0}" -gt 1792 ] && ! printf '%s' "$conf" | grep -q zerocopy; then
        echo "  REFUSING TO MEASURE: eno2 is at MTU ${ifmtu}; above 1792 mlx5 gives AF_XDP"
        echo "  copy mode instead of zero-copy and the arm reads about a third of the truth."
        echo "  Fix: sudo ip link set dev eno2 mtu 1500   (or put \`zerocopy\` in the config"
        echo "  so the fallback fails at bind rather than halving the result in silence)."
        dut "sudo pkill -9 -x $(basename "$BIN") 2>/dev/null; true" >/dev/null 2>&1
        exit 1
    fi
fi

for p in $(seq 1 "$PASSES"); do
    # The log MUST be removed first. /tmp is sticky and Ubuntu sets
    # fs.protected_regular=1, so root CANNOT redirect into a file owned by the
    # login user -- the launch fails with "Permission denied", nothing starts,
    # and the PREVIOUS run's log stays on disk reading exactly like a success.
    if [ "$GEN" = blast ]; then
        peer "sudo pkill -9 -x pio-blast 2>/dev/null; sudo rm -f /tmp/gen.log; sleep 1
          sudo sh -c 'setsid /tmp/pio-blast -i eno2 -dst-mac $DMAC -vlan $VLAN \
              -dst-ip 203.0.113.5 -src-ip 10.0.0.1 -flows $BLASTFLOWS -queues $GENQ -size $SIZE \
              -duration $((WARMUP + WIN + 20))s > /tmp/gen.log 2>&1 < /dev/null &'" >/dev/null 2>&1
    else
        peer "sudo pkill -9 -x teractl.qa 2>/dev/null; sudo rm -f /tmp/gen.log; sleep 1
          sudo sh -c 'setsid $GENRC traffic gen eno2 -backend afxdp -queues $GENQ \
              -vlan $VLAN -dst-mac $DMAC -src-ip 10.0.0.1 -dst-ip 203.0.113.5 \
              -flows $FLOWS -sport-scatter $SCAT -size $SIZE \
              -duration $((WARMUP + WIN + 20))s > /tmp/gen.log 2>&1 < /dev/null &'" >/dev/null 2>&1
    fi
    sleep "$WARMUP"
    if [ "$GEN" = blast ]; then GPROC=pio-blast; else GPROC=teractl.qa; fi
    if ! peer "pgrep -xc $GPROC" 2>/dev/null | grep -qE '^[1-9]'; then
        echo "  pass$p GENERATOR-NOT-RUNNING: $(peer 'sudo tail -3 /tmp/gen.log' 2>/dev/null | tr '\n' ' ')"
        continue
    fi
    r=$(dut "bash /tmp/m6/win.sh $WIN eno2")
    # Four witnesses, taken inside the same traffic run as the window.
    natj=$(dut "sudo $RC -socket $SOCK show nat 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g'")
    errs=$(dut "sudo $RC -socket $SOCK show nat errors 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' | awk 'NR>1 {printf \"%s=%s \", \$1, \$2}'")
    sess=$(echo "$natj" | awk '/^PAT:/{print $2}')
    echo "  pass$p $r"
    echo "  pass$p sessions=${sess:-?} want=$WANT errors[$errs]"
    echo "$LABEL pass$p $r sessions=${sess:-0} want=$WANT" >> "$EV/results.txt"
    echo "$LABEL pass$p naterrors $errs" >> "$EV/results.txt"
    printf '%s\n' "$natj" > "$EV/$LABEL.pass$p.nat.txt"
    peer "sudo pkill -9 -x $GPROC 2>/dev/null; true" >/dev/null 2>&1
    sleep 3
done

dut "sudo $RC -socket $SOCK show nat consistency" > "$EV/$LABEL.consistency.txt" 2>&1
dut "sudo pkill -9 -x teraplane.perf 2>/dev/null
     sudo ip link del eno2.$VLAN 2>/dev/null; sudo ip link del eno2.$OUTVLAN 2>/dev/null
     sudo ip link set dev eno2 xdp off 2>/dev/null; true" >/dev/null 2>&1
